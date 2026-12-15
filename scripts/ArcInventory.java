// Record the current copied-program function inventory after annotations.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import java.nio.file.*;
import java.io.*;

public class ArcInventory extends GhidraScript {
    public void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=1)throw new IllegalArgumentException("Expected new output directory");
        Path out=Paths.get(args[0]);
        if(Files.exists(out))throw new IOException("Refusing existing directory: "+out);
        Files.createDirectories(out);int count=0;
        try(PrintWriter writer=new PrintWriter(out.resolve("functions.tsv").toFile())) {
            writer.println("address\tsize\tname\tsignature");
            for(Function function:currentProgram.getFunctionManager().getFunctions(true)) {
                writer.println(function.getEntryPoint()+"\t"+function.getBody().getNumAddresses()+"\t"+
                    function.getName()+"\t"+function.getSignature());count++;
            }
        }
        Files.writeString(out.resolve("summary.json"),"{\"functions\":"+count+
            ",\"program\":\""+currentProgram.getName()+"\",\"inventory_only\":true}\n");
        println("Inventoried "+count+" copied-program functions");
    }
}
