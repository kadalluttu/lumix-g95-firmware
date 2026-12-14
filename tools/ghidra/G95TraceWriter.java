/* G95TraceWriter.java - trace the V-Log L gate struct in postboot5
 * Args: [0] output directory
 * - xrefs to struct pointer slot 0x053dd988
 * - xrefs to vlog_l format slot 0x053df1e0
 * - decompiles every function touching those + the yes/no & option converters
 */
//@category G95
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.app.decompiler.*;
import ghidra.app.util.*;
import java.io.*;
import java.util.*;

public class G95TraceWriter extends GhidraScript {
    public void run() throws Exception {
        StringBuilder sb = new StringBuilder();
        Address slot = toAddr(0x053DD988L);      // menu-state struct pointer slot
        Address fmtSlot = toAddr(0x053DF1E0L);   // vlog_l format-string pointer
        Address yesStr = toAddr(0x053DD990L);    // "yes"
        ReferenceManager rm = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();

        sb.append("=== Xrefs to struct slot 0x053dd988 ===\n");
        Set<Function> funcs = new TreeSet<>(Comparator.comparingLong(f -> f.getEntryPoint().getOffset()));
        for (Address a : new Address[] { slot, fmtSlot, yesStr }) {
            sb.append("--- refs to ").append(a).append(" ---\n");
            for (Reference r : rm.getReferencesTo(a)) {
                Address from = r.getFromAddress();
                sb.append(from).append("  type=").append(r.getReferenceType()).append("\n");
                Instruction ins = listing.getInstructionAt(from);
                if (ins != null) sb.append("    ").append(ins).append("\n");
                Function f = fm.getFunctionContaining(from);
                if (f != null) {
                    funcs.add(f);
                    sb.append("    in ").append(f.getName()).append(" @ ").append(f.getEntryPoint()).append("\n");
                }
            }
        }
        // converters
        for (long addr : new long[] { 0x053EC926L, 0x053EC972L, 0x053EC936L }) {
            Function f = fm.getFunctionAt(toAddr(addr));
            if (f != null) funcs.add(f);
        }
        // disassemble the window around the vlog_l call: find instruction referencing fmtSlot
        sb.append("\n=== Disasm window around vlog_l emission ===\n");
        for (Reference r : rm.getReferencesTo(fmtSlot)) {
            Address from = r.getFromAddress();
            Address start = from.getOffset() > 0x60 ? from.subtract(0x60) : from;
            Address end = from.add(0x60);
            for (Address a = start; a.getOffset() <= end.getOffset(); a = a.add(4)) {
                Instruction ins = listing.getInstructionAt(a);
                if (ins != null) sb.append(ins).append("\n");
            }
        }
        // decompiles
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        for (Function f : funcs) {
            sb.append("\n#### ").append(f.getName()).append(" @ ").append(f.getEntryPoint())
              .append(" (size ").append(f.getBody().getNumAddresses()).append(")\n");
            DecompileResults res = ifc.decompileFunction(f, 300, monitor);
            if (res != null && res.decompileCompleted()) {
                sb.append(res.getDecompiledFunction().getC());
            } else {
                sb.append("DECOMPILE FAILED\n");
            }
        }
        String outBase = getScriptArgs().length > 0 ? getScriptArgs()[0] : ".";
        File out = new File(outBase, "trace_writer.txt");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), "UTF-8")) {
            w.write(sb.toString());
        }
        println("wrote " + out.getAbsolutePath() + " (" + sb.length() + " chars)");
    }
}