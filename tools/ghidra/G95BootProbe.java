// SPDX-License-Identifier: MIT
// G95BootProbe.java — program.bin ThreadX boot deep-dive (struct-visibility thread).
// Args: [0] output directory
// Uses only toString()/address-level APIs (Ghidra 12.2 compatible).
//@category G95
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.app.decompiler.*;
import java.io.*;
import java.util.*;
import java.util.regex.*;

public class G95BootProbe extends GhidraScript {
    StringBuilder sb = new StringBuilder();
    DecompInterface ifc;

    public void run() throws Exception {
        ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();

        // ---------- 1+2: CP15 census (all MRC/MCR/MCRR/MRRC) ----------
        sb.append("========== CP15 CENSUS ==========\n");
        int cp15Count = 0;
        InstructionIterator it = listing.getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            String s = ins.toString();
            if (s.startsWith("MRC") || s.startsWith("MCR")) {
                cp15Count++;
                Function f = fm.getFunctionContaining(ins.getAddress());
                sb.append(ins.getAddress()).append("  ").append(s)
                  .append("   [").append(f != null ? f.getName() : "(nofunc)").append("]\n");
            }
        }
        sb.append("total MRC/MCR instructions: ").append(cp15Count).append("\n\n");

        // ---------- 3: entry area ----------
        sb.append("========== ENTRY AREA ==========\n");
        long[] entryAddrs = { 0x03E80000L, 0x0434B748L };
        for (long a : entryAddrs) {
            Address ad = toAddr(a);
            Function f = fm.getFunctionAt(ad);
            if (f == null) f = fm.getFunctionContaining(ad);
            sb.append("--- ").append(ad).append(" function: ")
              .append(f != null ? f.getName() + " @" + f.getEntryPoint() : "(none)")
              .append("---\n");
            if (f != null) decompile(f);
            for (long o = a; o < a + 0x80; o += 2) {
                Instruction ins = listing.getInstructionAt(toAddr(o));
                if (ins != null) sb.append("  ").append(ins).append("\n");
            }
        }

        // ---------- 4: table/string consumers ----------
        sb.append("\n========== TABLE/STRING CONSUMERS ==========\n");
        long[] targets = {
            0x03E80100L, // copy table
            0x0466AD84L, // module table
            0x0479ACC0L, // ThreadX version string
            0x089B4000L, // postboot5 dest
            0x08AB2100L, // postboot5 footprint end (w2)
            0x08A9C9F8L, // menu struct base
        };
        Set<Function> consumers = new TreeSet<>(Comparator.comparingLong(f -> f.getEntryPoint().getOffset()));
        for (long t : targets) {
            Address ta = toAddr(t);
            sb.append("--- refs to ").append(ta).append(" ---\n");
            int n = 0;
            for (Reference r : rm.getReferencesTo(ta)) {
                n++;
                if (n > 40) { sb.append("  ...truncated\n"); break; }
                Address from = r.getFromAddress();
                Instruction ins = listing.getInstructionAt(from);
                sb.append("  ").append(from).append(" type=").append(r.getReferenceType());
                if (ins != null) sb.append(" | ").append(ins);
                sb.append("\n");
                Function f = fm.getFunctionContaining(from);
                if (f != null) {
                    sb.append("    in ").append(f.getName()).append(" @ ").append(f.getEntryPoint()).append("\n");
                    if (t == 0x03E80100L || t == 0x0466AD84L) consumers.add(f);
                }
            }
            if (n == 0) sb.append("  (no references)\n");
        }

        sb.append("\n========== COPY/MODULE TABLE CONSUMER DECOMPILES ==========\n");
        for (Function f : consumers) {
            sb.append("\n#### ").append(f.getName()).append(" @ ").append(f.getEntryPoint()).append("\n");
            decompile(f);
        }

        // ---------- 5: immediate scan for 0x08 window (string-based) ----------
        sb.append("\n========== 0x08-WINDOW IMMEDIATE SCAN ==========\n");
        Pattern p32 = Pattern.compile("0x0?8[89ab][0-9a-fA-F]{4}\\b");
        Pattern pMovt = Pattern.compile("#0x8a9\\b|#0x89b\\b|#0x8ab\\b");
        it = listing.getInstructions(true);
        int immHits = 0;
        while (it.hasNext()) {
            Instruction ins = it.next();
            String s = ins.toString();
            if (p32.matcher(s).find() || pMovt.matcher(s).find()) {
                immHits++;
                if (immHits <= 400) {
                    Function f = fm.getFunctionContaining(ins.getAddress());
                    sb.append(ins.getAddress()).append("  ").append(s)
                      .append("   [").append(f != null ? f.getName() : "(nofunc)").append("]\n");
                }
            }
        }
        sb.append("total 0x08-window immediate hits: ").append(immHits).append("\n");

        // ---------- 6: function names mentioning threadx/smp ----------
        sb.append("\n========== FUNCTION NAME SEARCH (tx/smp/threadx) ==========\n");
        int nameHits = 0;
        for (Function f : fm.getFunctions(true)) {
            String n = f.getName().toLowerCase();
            if (n.contains("tx_") || n.contains("_tx") || n.contains("threadx") || n.contains("smp")) {
                nameHits++;
                if (nameHits <= 80) sb.append("  ").append(f.getEntryPoint()).append("  ").append(f.getName()).append("\n");
            }
        }
        sb.append("total name hits: ").append(nameHits).append("\n");

        // ---------- write ----------
        String outBase = getScriptArgs().length > 0 ? getScriptArgs()[0] : ".";
        File out = new File(outBase, "boot_probe_program.txt");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), "UTF-8")) {
            w.write(sb.toString());
        }
        println("wrote " + out.getAbsolutePath() + " (" + sb.length() + " chars)");
    }

    void decompile(Function f) {
        try {
            DecompileResults res = ifc.decompileFunction(f, 120, monitor);
            if (res != null && res.decompileCompleted()) {
                sb.append(res.getDecompiledFunction().getC());
            } else {
                sb.append("DECOMPILE FAILED\n");
            }
        } catch (Exception e) {
            sb.append("DECOMPILE ERROR: ").append(e).append("\n");
        }
    }
}
