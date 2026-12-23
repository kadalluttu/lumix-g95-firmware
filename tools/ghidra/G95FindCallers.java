/* G95FindCallers.java - for each target function address (hex args after [0]=outdir),
 * list every reference (callers / data refs) and the containing function.
 * Also decompile the first target if --dec is not wanted; here we just map callers.
 */
//@category G95
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class G95FindCallers extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        StringBuilder sb = new StringBuilder();
        ReferenceManager rm = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing lm = currentProgram.getListing();
        for (int i = 1; i < args.length; i++) {
            long a = Long.parseLong(args[i], 16);
            Address addr = toAddr(a);
            sb.append("\n==== target ").append(addr).append(" ====\n");
            Function tf = fm.getFunctionAt(addr);
            if (tf == null) tf = fm.getFunctionContaining(addr);
            sb.append("  target function: ").append(tf != null ? tf.getName() : "(none)").append("\n");
            java.util.Iterator<Reference> it = rm.getReferencesTo(addr);
            int total = 0; while (it.hasNext()) { it.next(); total++; }
            sb.append("  references: ").append(total).append("\n");
            it = rm.getReferencesTo(addr);
            int shown = 0;
            while (it.hasNext()) {
                Reference r = it.next();
                Address from = r.getFromAddress();
                Function cf = fm.getFunctionContaining(from);
                Instruction ins = lm.getInstructionAt(from);
                String txt = ins != null ? ins.toString() : "(no insn)";
                sb.append("    from ").append(from)
                  .append(" in ").append(cf != null ? cf.getName() : "?")
                  .append("  [").append(r.getReferenceType()).append("]  ")
                  .append(txt).append("\n");
                if (++shown >= 40) { sb.append("    ... (truncated)\n"); break; }
            }
        }
        String outBase = args.length > 0 ? args[0] : ".";
        File out = new File(outBase, "callers.txt");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), "UTF-8")) { w.write(sb.toString()); }
        println("wrote " + out.getAbsolutePath() + " (" + sb.length() + " chars)");
    }
}
