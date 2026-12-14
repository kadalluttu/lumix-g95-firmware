// SPDX-License-Identifier: MIT
// G95 findings exporter: functions table, strings, keyword xrefs, and
// targeted decompilation of functions that reference interesting strings.
// @category G95
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.model.data.DataTypeComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.io.BufferedWriter;
import java.util.*;

public class G95ExportFindings extends GhidraScript {
    public void run() throws Exception {
        Path outBase = Path.of(getScriptArgs()[0]);
        int decompileLimit = getScriptArgs().length > 1 ? Integer.parseInt(getScriptArgs()[1]) : 40;
        String pname = currentProgram.getName().replaceAll("[^A-Za-z0-9_.]", "_");
        Path out = outBase.resolve(pname);
        Files.createDirectories(out);

        // ---------- functions table ----------
        int total = 0;
        try (BufferedWriter t = Files.newBufferedWriter(out.resolve("functions.tsv"), StandardCharsets.UTF_8)) {
            t.write("entry\tname\tbody_bytes\texternal\tthunk\n");
            FunctionIterator fs = currentProgram.getFunctionManager().getFunctions(true);
            while (fs.hasNext()) {
                Function f = fs.next();
                total++;
                t.write(f.getEntryPoint() + "\t" + f.getName() + "\t"
                        + f.getBody().getNumAddresses() + "\t" + f.isExternal() + "\t" + f.isThunk() + "\n");
            }
        }
        println("G95: " + total + " functions");

        // ---------- strings (defined + undefined data) ----------
        Map<Address, String> strings = new TreeMap<>();
        DataIterator di = currentProgram.getListing().getDefinedData(true);
        while (di.hasNext()) {
            Data d = di.next();
            Object v = d.getValue();
            if (v instanceof String) {
                String s = ((String) v).trim();
                if (s.length() >= 4) strings.put(d.getAddress(), s);
            }
        }
        // also scan raw initialized bytes for NUL-terminated ASCII runs
        for (MemoryBlock blk : currentProgram.getMemory().getBlocks()) {
            if (!blk.isInitialized()) continue;
            int len = (int) Math.min(blk.getSize(), Integer.MAX_VALUE - 1L);
            byte[] data = new byte[len];
            currentProgram.getMemory().getBytes(blk.getStart(), data);
            int i = 0;
            while (i < data.length) {
                int j = i;
                while (j < data.length && data[j] >= 0x20 && data[j] < 0x7f) j++;
                if (j - i >= 6 && j < data.length && data[j] == 0) {
                    Address a = blk.getStart().add(i);
                    strings.putIfAbsent(a, new String(data, i, j - i, StandardCharsets.US_ASCII));
                }
                i = j + 1;
            }
        }
        try (BufferedWriter t = Files.newBufferedWriter(out.resolve("strings.tsv"), StandardCharsets.UTF_8)) {
            for (Map.Entry<Address, String> e : strings.entrySet())
                t.write(e.getKey() + "\t" + e.getValue().replace("\t", " ") + "\n");
        }
        println("G95: " + strings.size() + " strings");

        // ---------- keyword hits + referencing functions ----------
        List<String> keywords = new ArrayList<>(Arrays.asList(
                "vlog", "v-log", "v_log", "422", "limit", "29:59", "rec_time",
                "rectime", "rec time", "overheat", "temperature", "dc-g", "lumix",
                "model", "threadx", "activation", "import", "4:2:2", "10-bit",
                "10 bit", "timecode", "time code", "movie", "mp4", "avchd",
                "gamut", "colormode", "creative", "analog", "rec run", "max_rec",
                "menu_item", "gamma", "sty_"));
        Map<Address, String> hits = new TreeMap<>();
        for (Map.Entry<Address, String> e : strings.entrySet()) {
            String low = e.getValue().toLowerCase(Locale.ROOT);
            for (String k : keywords) {
                if (low.contains(k)) { hits.put(e.getKey(), e.getValue()); break; }
            }
        }
        try (BufferedWriter t = Files.newBufferedWriter(out.resolve("keyword_strings.tsv"), StandardCharsets.UTF_8)) {
            for (Map.Entry<Address, String> e : hits.entrySet())
                t.write(e.getKey() + "\t" + e.getValue().replace("\t", " ") + "\n");
        }
        println("G95: " + hits.size() + " keyword strings");

        // map referencing functions for keyword strings (via references to the string address)
        ReferenceManager rm = currentProgram.getReferenceManager();
        Map<Function, Set<String>> fnStrings = new LinkedHashMap<>();
        for (Map.Entry<Address, String> e : hits.entrySet()) {
            ReferenceIterator ri = rm.getReferencesTo(e.getKey());
            Set<Function> seen = new HashSet<>();
            while (ri.hasNext()) {
                Reference r = ri.next();
                Function f = getFunctionAt(r.getFromAddress());
                if (f == null) {
                    Function containing = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
                    if (containing != null) f = containing;
                }
                if (f != null) {
                    seen.add(f);
                    fnStrings.computeIfAbsent(f, k -> new LinkedHashSet<>()).add(e.getValue());
                }
            }
        }
        try (BufferedWriter t = Files.newBufferedWriter(out.resolve("keyword_xrefs.tsv"), StandardCharsets.UTF_8)) {
            t.write("function_entry\tfunction_name\treferenced_strings\n");
            for (Map.Entry<Function, Set<String>> e : fnStrings.entrySet())
                t.write(e.getKey().getEntryPoint() + "\t" + e.getKey().getName() + "\t"
                        + String.join(" | ", e.getValue()).replace("\t", " ") + "\n");
        }
        println("G95: " + fnStrings.size() + " functions reference keyword strings");

        // ---------- targeted decompilation ----------
        DecompInterface dec = new DecompInterface();
        if (!dec.openProgram(currentProgram)) { println("G95: decompiler unavailable"); return; }
        int n = 0;
        try (BufferedWriter c = Files.newBufferedWriter(out.resolve("targeted_decompiled.c"), StandardCharsets.UTF_8)) {
            c.write("/* Panasonic DC-G95 program component: functions referencing V-Log/recording-limit\n"
                  + " * related strings. Generated names are provisional; not original source. */\n\n");
            for (Map.Entry<Function, Set<String>> e : fnStrings.entrySet()) {
                if (n >= decompileLimit) break;
                if (monitor.isCancelled()) break;
                Function f = e.getKey();
                DecompileResults r = dec.decompileFunction(f, 60, monitor);
                c.write("\n/* " + f.getEntryPoint() + " " + f.getName() + " refs: "
                        + String.join(" | ", e.getValue()) + " */\n");
                if (r.decompileCompleted() && r.getDecompiledFunction() != null) {
                    c.write(r.getDecompiledFunction().getC());
                    n++;
                } else {
                    c.write("/* decompile failed: " + r.getErrorMessage() + " */\n");
                }
            }
        } finally { dec.dispose(); }
        println("G95: decompiled " + n + " targeted functions -> " + out);
    }
}