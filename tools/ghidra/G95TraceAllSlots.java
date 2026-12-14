/* G95TraceAllSlots.java - decompile every function referencing any of the 45 literal
 * slots pointing into the menu-state struct region (0x08A9C000..0x08A9E000) in postboot5.
 * Goal: locate the code that WRITES field [0x55] (base+0x154 = V-Log L enable).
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

public class G95TraceAllSlots extends GhidraScript {
    public void run() throws Exception {
        long[] slots = {
            0x053DD258L, 0x053DD25CL, 0x053DD674L, 0x053DD988L, 0x053E10E0L,
            0x053E149CL, 0x053E3200L, 0x053E38FCL, 0x053E3FDCL, 0x053E4418L,
            0x053E4B9CL, 0x053E5024L, 0x053E56B0L, 0x053E5C30L, 0x053E61D0L,
            0x053E67D4L, 0x053E6E34L, 0x053E73A8L, 0x053E7930L, 0x053E7F54L,
            0x053E86C8L, 0x053E86D0L, 0x053E8CD4L, 0x053E9334L, 0x053E9778L,
            0x053E9ED8L, 0x053EA43CL, 0x053EAB50L, 0x053EB04CL, 0x053EB77CL,
            0x053EBCC8L, 0x053EC0E8L, 0x053EC55CL, 0x053EC9C0L, 0x053ECBF8L,
            0x053ED140L, 0x053ED244L, 0x053ED81CL, 0x053EDC50L, 0x053EDCA4L,
            0x053EE2B4L, 0x053EE354L, 0x053EEFBCL, 0x053EEFC0L, 0x053EF914L
        };
        StringBuilder sb = new StringBuilder();
        ReferenceManager rm = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        Map<String, Function> byName = new TreeMap<>();
        for (long s : slots) {
            for (Reference r : rm.getReferencesTo(toAddr(s))) {
                Function f = fm.getFunctionContaining(r.getFromAddress());
                if (f != null) byName.putIfAbsent(f.getName(), f);
            }
        }
        sb.append("Functions touching struct slots: ").append(byName.size()).append("\n");
        for (String n : byName.keySet()) sb.append("  ").append(n).append("\n");

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        for (Function f : byName.values()) {
            sb.append("\n#### ").append(f.getName()).append(" @ ").append(f.getEntryPoint()).append("\n");
            DecompileResults res = ifc.decompileFunction(f, 300, monitor);
            if (res != null && res.decompileCompleted()) sb.append(res.getDecompiledFunction().getC());
            else sb.append("DECOMPILE FAILED\n");
        }
        String outBase = getScriptArgs().length > 0 ? getScriptArgs()[0] : ".";
        File out = new File(outBase, "all_slot_funcs.txt");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), "UTF-8")) {
            w.write(sb.toString());
        }
        println("wrote " + out.getAbsolutePath() + " (" + sb.length() + " chars, " + byName.size() + " funcs)");
    }
}