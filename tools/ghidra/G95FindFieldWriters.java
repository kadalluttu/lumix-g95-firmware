/* G95FindFieldWriters.java - find all STORE instructions writing to menu-state struct
 * field byte-offsets 0x134..0x1C0 (photo-style enable/option block), plus any store
 * whose base register was loaded from one of the four struct-base literal slots.
 * Args: [0] output directory
 */
//@category G95
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import java.io.*;
import java.util.*;

public class G95FindFieldWriters extends GhidraScript {
    public void run() throws Exception {
        StringBuilder sb = new StringBuilder();
        Listing listing = currentProgram.getListing();

        // Text-based scan for str with immediate offset in range (API-robust)
        long lo = 0x134L, hi = 0x1C0L;
        java.util.regex.Pattern p = java.util.regex.Pattern.compile("#0x([0-9a-fA-F]+)");
        InstructionIterator it = listing.getInstructions(true);
        int count = 0, scanned = 0;
        while (it.hasNext()) {
            Instruction ins = it.next();
            scanned++;
            String s = ins.toString();
            if (s == null || !s.startsWith("str")) continue;
            java.util.regex.Matcher m = p.matcher(s);
            while (m.find()) {
                long v;
                try { v = Long.parseLong(m.group(1), 16); } catch (Exception e) { continue; }
                if (v >= lo && v <= hi) {
                    Function f = currentProgram.getFunctionManager().getFunctionContaining(ins.getAddress());
                    sb.append(ins.getAddress()).append("  ").append(s);
                    if (f != null) sb.append("   [in ").append(f.getName()).append(" @ ").append(f.getEntryPoint()).append("]");
                    sb.append("\n");
                    count++;
                    break;
                }
            }
        }
        sb.append("\nScanned ").append(scanned).append(" instructions; candidates: ").append(count).append("\n");

        String outBase = getScriptArgs().length > 0 ? getScriptArgs()[0] : ".";
        File out = new File(outBase, "field_writers.txt");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), "UTF-8")) {
            w.write(sb.toString());
        }
        println("wrote " + out.getAbsolutePath());
    }
}