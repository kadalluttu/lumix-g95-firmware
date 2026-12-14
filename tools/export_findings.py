# Export findings from the analyzed G95 program image (Ghidra postScript).
# Writes functions.csv, strings.txt and keyword hits to the ghidra-out dir.
# @category G95
# @title Export Findings

import os
import re

OUT = r"C:\Users\hapsa\AppData\Local\Temp\lumix-g95-research\ghidra-out"
os.makedirs(OUT, exist_ok=True)

prog = currentProgram
base = prog.getImageBase()
print("Image base:", base)

# ---- functions ----
fm = prog.getFunctionManager()
funcs = sorted(fm.getFunctions(True), key=lambda f: f.entry.getOffset())
with open(os.path.join(OUT, "functions.csv"), "w", encoding="utf-8") as fh:
    fh.write("entry,exit,name,size,num_blocks\n")
    for f in funcs:
        body = f.getBody()
        size = body.numBytes if hasattr(body, "numBytes") else 0
        fh.write("%s,%s,%s,%d,%d\n" % (f.entry, f.thunked, f.name, size,
                                       body.getNumBlocks()))
print("functions:", len(funcs))

# ---- strings (from raw memory, not just defined data) ----
listing = prog.getListing()
mem = prog.getMemory()
strings = {}
for blk in mem.getBlocks():
    if not blk.isInitialized():
        continue
    start = blk.start
    data = blk.getBytes(0, blk.getSize())
    for m in re.finditer(rb"[\x20-\x7e]{6,}\x00", bytes(data)):
        addr = start.add(m.start())
        s = m.group()[:-1].decode("ascii")
        if addr not in strings:
            strings[addr] = s
with open(os.path.join(OUT, "strings.txt"), "w", encoding="utf-8") as fh:
    for addr in sorted(strings):
        fh.write("%s\t%s\n" % (addr, strings[addr]))
print("strings:", len(strings))

# ---- keyword hits ----
KEYWORDS = ["v-log", "vlog", "v_log", "422", "limit", "rec limit", "29:59",
            "30 min", "30min", "overheat", "temperature", "temp ", "dc-g",
            "lumix", "model", "threadx", "import", "activation", "vrt",
            "anamorphic", "4:2:2", "10-bit", "10 bit", "hdmphi", "time code",
            "timecode", "rec run", "rec_start", "movie", "mp4", "avchd"]
hits = []
for addr in sorted(strings):
    s = strings[addr]
    low = s.lower()
    if any(k in low for k in KEYWORDS):
        hits.append((addr, s))
with open(os.path.join(OUT, "keyword_hits.txt"), "w", encoding="utf-8") as fh:
    for addr, s in hits:
        fh.write("%s\t%s\n" % (addr, s))
print("keyword hits:", len(hits))

# defined-string references for the most interesting ones
print("DONE ->", OUT)