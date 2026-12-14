/* G95TraceStructWriter.java - find code touching the menu-state struct at 0x08A9C9F8
 * Args: [0] output directory
 */
//@category G95
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.app.decompiler.*;
import java.io.*;
import java.util.*;

public class G95TraceStructWriter extends GhidraScript {
    public void run() throws Exception {
        StringBuilder sb = new StringBuilder();
        ReferenceManager rm = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);

        // literal pool words holding the struct base 0x08A9C9F8
        long[] literals = { 0x053DD258L, 0x053DD674L, 0x053DD988L, 0x053E10E0L };
        Set<Function> funcs = new TreeSet<>(Comparator.comparingLong(f -> f.getEntryPoint().getOffset()));

        for (long lit : literals) {
            Address la = toAddr(lit);
            sb.append("=== refs to literal ").append(la).append(" ===\n");
            for (Reference r : rm.getReferencesTo(la)) {
                Address from = r.getFromAddress();
                Instruction ins = listing.getInstructionAt(from);
                sb.append(from).append("  type=").append(r.getReferenceType());
                if (ins != null) sb.append("  | ").append(ins);
                sb.append("\n");
                Function f = fm.getFunctionContaining(from);
                if (f != null) {
                    sb.append("    in ").append(f.getName()).append(" @ ").append(f.getEntryPoint()).append("\n");
                    funcs.add(f);
                } else {
                    sb.append("    (no function)\n");
                }
            }
        }

        // disassemble windows around each literal's code users
        for (long lit : literals) {
            for (Reference r : rm.getReferencesTo(toAddr(lit))) {
                Address from = r.getFromAddress();
                sb.append("\n=== disasm window around ").append(from).append(" ===\n");
                long startOff = Math.max(0, from.getOffset() - 0x80);
                for (long o = startOff; o <= from.getOffset() + 0x80; o += 2) {
                    Instruction ins = listing.getInstructionAt(toAddr(o));
                    if (ins != null) sb.append(ins).append("\n");
                }
            }
        }

        // decompile every function found
        for (Function f : funcs) {
            sb.append("\n#### ").append(f.getName()).append(" @ ").append(f.getEntryPoint()).append("\n");
            DecompileResults res = ifc.decompileFunction(f, 300, monitor);
            if (res != null && res.decompileCompleted()) sb.append(res.getDecompiledFunction().getC());
            else sb.append("DECOMPILE FAILED\n");
        }

        String outBase = getScriptArgs().length > 0 ? getScriptArgs()[0] : ".";
        File out = new File(outBase, "trace_struct_writer.txt");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), "UTF-8")) {
            w.write(sb.toString());
        }
        println("wrote " + out.getAbsolutePath() + " (" + sb.length() + " chars)");
    }
}