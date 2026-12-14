/* G95DecompileList.java - decompile a fixed list of functions (args: [0] outdir, then function addresses as hex)
 */
//@category G95
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.app.decompiler.*;
import ghidra.app.util.*;
import java.io.*;

public class G95DecompileList extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        StringBuilder sb = new StringBuilder();
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        FunctionManager fm = currentProgram.getFunctionManager();
        for (int i = 1; i < args.length; i++) {
            long a = Long.parseLong(args[i], 16);
            Address addr = toAddr(a);
            Function f = fm.getFunctionAt(addr);
            if (f == null) f = fm.getFunctionContaining(addr);
            sb.append("\n#### ").append(f != null ? f.getName() : ("UNK_" + args[i])).append(" @ ").append(addr).append("\n");
            if (f == null) { sb.append("NO FUNCTION\n"); continue; }
            DecompileResults res = ifc.decompileFunction(f, 300, monitor);
            if (res != null && res.decompileCompleted()) sb.append(res.getDecompiledFunction().getC());
            else sb.append("DECOMPILE FAILED\n");
            // also list calls from this function (to trace callers indirectly)
        }
        String outBase = args.length > 0 ? args[0] : ".";
        File out = new File(outBase, "decompile_list.txt");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), "UTF-8")) {
            w.write(sb.toString());
        }
        println("wrote " + out.getAbsolutePath() + " (" + sb.length() + " chars)");
    }
}