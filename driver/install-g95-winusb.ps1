param([Parameter(Mandatory=$true)][string]$ResultPath)

# WinUSB driver install for the Lumix G95/G90/G91 service interface
# (04da:2370, class ff/a0/b0). Independently implemented using the Windows
# INF/catalog/PnP approach demonstrated by the MIT-licensed community
# research (flickering-star/lumix-firmware-research, LumiMod/Lumix_Tool).
# Only this helper is elevated; it installs no software other than the
# WinUSB binding for the connected service-mode camera.
$ErrorActionPreference = 'Stop'
$result = [ordered]@{ok=$false; step='camera'; message=''; output=''; rebootRequired=$false}
$work = $null
$cert = $null
$installed = $false
$thumbprint = $null

function Property($device, $key) {
    try { return (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName $key -ErrorAction Stop).Data }
    catch { return $null }
}
function Camera {
    # The reviewed service interface is non-composite. No normal USB mode,
    # wildcard product ID, hub, or other interface is included.
    $devices = @(Get-PnpDevice -PresentOnly | Where-Object {
        $_.InstanceId -match '^USB\\VID_04DA&PID_2370\\[^\\]+$'
    })
    if ($devices.Count -ne 1) { throw 'Connect exactly one awake G95/G90/G91 in service mode, then retry the WinUSB install.' }
    $device = $devices[0]
    $model = Property $device 'DEVPKEY_Device_BusReportedDeviceDesc'
    if ($model -notin @('DC-G95','DC-G90','DC-G91','DC-G99')) {
        throw ('The service device does not identify as a supported G95-family camera: ' + $model)
    }
    return $device
}
function Ready($device) {
    if ((Property $device 'DEVPKEY_Device_Service') -ine 'WinUSB') { return $false }
    if ((Property $device 'DEVPKEY_Device_ProblemCode') -ne 0) { return $false }
    $path = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\' + $device.InstanceId + '\Device Parameters'
    try {
        $properties = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
        return @($properties.DeviceInterfaceGUIDs | Where-Object { $_ -match '^\{[0-9a-fA-F-]{36}\}$' }).Count -gt 0
    } catch { return $false }
}

try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The USB driver helper needs Windows administrator approval.'
    }
    $camera = Camera
    $instance = $camera.InstanceId
    if (Ready $camera) {
        $result.ok = $true
        $result.step = 'complete'
        $result.message = 'WinUSB is already installed for the connected camera.'
    } else {
        $work = Join-Path ([IO.Path]::GetTempPath()) ('Lumix-G95-WinUSB-' + [guid]::NewGuid().ToString('N'))
        $package = Join-Path $work 'package'
        New-Item -ItemType Directory -Path $package | Out-Null
        $inf = Join-Path $package 'lumix_g95_winusb.inf'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'lumix_g95_winusb.inf') -Destination $inf

        $result.step = 'certificate'
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Lumix G95 USB 04DA-2370' `
            -FriendlyName 'Lumix G95 WinUSB driver package' -CertStoreLocation Cert:\LocalMachine\My `
            -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable `
            -NotAfter (Get-Date).AddYears(5)
        $thumbprint = $cert.Thumbprint
        $cer = Join-Path $work 'lumix-g95-usb.cer'
        Export-Certificate -Cert $cert -FilePath $cer | Out-Null
        foreach ($store in @('Root','TrustedPublisher')) {
            Import-Certificate -FilePath $cer -CertStoreLocation ('Cert:\LocalMachine\' + $store) | Out-Null
        }
        $result.step = 'catalog'
        $catalog = Join-Path $work 'lumix_g95_winusb.cat'
        New-FileCatalog -Path $package -CatalogFilePath $catalog -CatalogVersion 2 | Out-Null
        $signed = Set-AuthenticodeSignature -FilePath $catalog -Certificate $cert -HashAlgorithm SHA256
        if ($signed.Status -ne 'Valid') { throw ('Driver catalog signing failed: ' + $signed.StatusMessage) }
        Copy-Item -LiteralPath $catalog -Destination $package

        # Recheck identity immediately before changing any device binding.
        $camera = Camera
        if ($camera.InstanceId -ne $instance) { throw 'The connected camera changed during preparation. Retry with the original camera.' }
        $result.step = 'install'
        $lines = & "$env:SystemRoot\System32\pnputil.exe" /add-driver $inf /install 2>&1
        $code = $LASTEXITCODE
        $result.output = ($lines | Out-String).Trim()
        if ($code -notin @(0,3010,1641)) { throw ('Windows rejected the WinUSB package (exit ' + $code + '). ' + $result.output) }
        $installed = $true
        $result.rebootRequired = $code -in @(3010,1641)

        # PnPUtil may retain a higher-ranked existing driver. The documented
        # NewDev API forces our exact hardware ID onto the prepared WinUSB INF.
        $camera = Camera
        if ($camera.InstanceId -ne $instance) { throw 'The connected camera changed during installation.' }
        if (-not (Ready $camera)) {
            $result.step = 'bind'
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class LumixWinUSB {
    [DllImport("newdev.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool UpdateDriverForPlugAndPlayDevicesW(
        IntPtr parent, string hardwareId, string inf, uint flags,
        [MarshalAs(UnmanagedType.Bool)] ref bool rebootRequired);
}
'@
            $reboot = $false
            if (-not [LumixWinUSB]::UpdateDriverForPlugAndPlayDevicesW([IntPtr]::Zero,
                    'USB\VID_04DA&PID_2370', $inf, 1, [ref]$reboot)) {
                throw ('Windows could not bind WinUSB (error ' + [Runtime.InteropServices.Marshal]::GetLastWin32Error() + ').')
            }
            $result.rebootRequired = $result.rebootRequired -or $reboot
        }
        $result.step = 'verify'
        for ($attempt=0; $attempt -lt 20; $attempt++) {
            $current = Get-PnpDevice -PresentOnly -InstanceId $instance -ErrorAction SilentlyContinue
            if ($current -and (Ready $current)) { $result.ok = $true; break }
            Start-Sleep -Milliseconds 250
        }
        if (-not $result.ok) {
            throw 'Windows added the package but WinUSB is not active yet. Reconnect the camera, or restart Windows if requested, then retry.'
        }
        $result.step = 'complete'
        $result.message = 'WinUSB is installed and active. Reconnect the awake service camera, then run the probe tool.'
    }
} catch {
    $result.message = $_.Exception.Message
} finally {
    # Keep only the public certificate needed to validate the installed package.
    # Remove the temporary signing key, and remove new trust on a failed stage.
    if ($thumbprint) {
        Remove-Item -LiteralPath ('Cert:\LocalMachine\My\' + $thumbprint) -DeleteKey -Force -ErrorAction SilentlyContinue
        if (-not $installed) {
            foreach ($store in @('Root','TrustedPublisher')) {
                Remove-Item -LiteralPath ('Cert:\LocalMachine\' + $store + '\' + $thumbprint) -Force -ErrorAction SilentlyContinue
            }
        }
    }
    if ($work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    $json = $result | ConvertTo-Json -Depth 4 -Compress
    [IO.File]::WriteAllText($ResultPath, $json, (New-Object Text.UTF8Encoding($false)))
}
if ($result.ok) { exit 0 } else { exit 1 }
