// Ghidra headless post-script used by reforge: decompile the functions at the
// given addresses and write their C to a file.
//
// Arguments: <output file> <image base reforge uses> <address> [<address> ...]
// @category Reforge

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class ReforgeDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            printerr("usage: ReforgeDecompile <out> <imagebase> <address>...");
            return;
        }
        // Ghidra relocates position-independent files; shift addresses to match.
        long delta = currentProgram.getImageBase().getOffset() - Long.decode(args[1]);
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(
                new OutputStreamWriter(new FileOutputStream(new File(args[0])), "UTF-8"))) {
            out.println("//@@delta " + delta);
            for (int i = 2; i < args.length; i++) {
                out.println("//@@function " + args[i]);
                long va = Long.decode(args[i]);
                Address addr = currentProgram.getAddressFactory()
                        .getDefaultAddressSpace().getAddress(va + delta);
                Function fn = getFunctionContaining(addr);
                if (fn == null) {
                    fn = createFunction(addr, null);
                }
                if (fn == null) {
                    out.println("// no function at " + args[i]);
                    continue;
                }
                DecompileResults res = decomp.decompileFunction(fn, 120, monitor);
                if (res.decompileCompleted()) {
                    out.println(res.getDecompiledFunction().getC());
                } else {
                    out.println("// decompile failed at " + args[i] + ": " + res.getErrorMessage());
                }
            }
        } finally {
            decomp.dispose();
        }
    }
}
