// Ghidra headless GhidraScript: apply StarForce IAT labels + verify the dump.
// Args: <iat_map.txt>
// @category StarForce
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class sf_verify extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String mapfile = args.length > 0 ? args[0] : null;
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager refs = currentProgram.getReferenceManager();
        SymbolTable st = currentProgram.getSymbolTable();

        println("=== SF-VERIFY ===");
        println("program: " + currentProgram.getName());
        println("imagebase: " + currentProgram.getImageBase());
        println("functions: " + fm.getFunctionCount());

        int labeled = 0;
        HashMap<String, Address> byName = new HashMap<String, Address>();
        if (mapfile != null) {
            BufferedReader br = new BufferedReader(new FileReader(mapfile));
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                int t = line.indexOf('\t');
                if (t < 0) continue;
                String vas = line.substring(0, t), name = line.substring(t + 1);
                long va;
                try { va = Long.parseLong(vas.replace("0x", ""), 16); }
                catch (Exception e) { continue; }
                Address a = sp.getAddress(va);
                String safe = "IAT_" + name.replaceAll("[^A-Za-z0-9_]", "_");
                try { createLabel(a, safe, true); labeled++; byName.put(name, a); }
                catch (Exception e) {}
            }
            br.close();
        }
        println("labeled_slots: " + labeled);

        String[] probes = {
            "KERNEL32.dll!CreateFileW", "KERNEL32.dll!GetModuleHandleW",
            "KERNEL32.dll!LoadLibraryA", "WS2_32.dll!connect",
            "ADVAPI32.dll!RegOpenKeyExA", "WINSCARD.dll!SCardTransmit",
            "USER32.dll!MessageBoxW", "WININET.dll!InternetOpenA" };
        println("-- named call-site proof (xrefs to thunk slot) --");
        for (String p : probes) {
            Address a = byName.get(p);
            if (a == null) continue;
            int n = refs.getReferenceCountTo(a);
            println(String.format("  %-34s slot=%s xrefs=%d", p, a, n));
        }

        println("-- entry points --");
        AddressIterator it = st.getExternalEntryPointIterator();
        int c = 0;
        while (it.hasNext() && c < 4) {
            Address ea = it.next();
            Instruction ins = getInstructionAt(ea);
            String txt = (ins != null) ? ins.toString() : "<no instr>";
            String tgt = "";
            if (ins != null) {
                for (Reference r : ins.getReferencesFrom()) {
                    for (Symbol s : st.getSymbols(r.getToAddress())) {
                        if (s.getName().startsWith("IAT_")) tgt = " -> " + s.getName();
                    }
                }
            }
            println("  entry " + ea + " : " + txt + tgt);
            c++;
        }
        println("=== SF-VERIFY-DONE ===");
    }
}
