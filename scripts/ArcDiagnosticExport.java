// Use a separately built decompiler with diagnostic-only error messages; leave installed executable unchanged.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.io.*;
import java.lang.reflect.Field;
public class ArcDiagnosticExport extends GhidraScript {
 public void run() throws Exception {
  String[] a=getScriptArgs();Path out=Paths.get(a[2]);Files.createDirectory(out);
  Field exe=DecompileProcessFactory.class.getDeclaredField("exepath");exe.setAccessible(true);Object previous=exe.get(null);
  DecompInterface dc=null;
  try(PrintWriter w=new PrintWriter(out.resolve("errors.tsv").toFile())) {
   exe.set(null,Paths.get(a[0]).toAbsolutePath().toString());dc=new DecompInterface();
   DecompileOptions options=new DecompileOptions();options.setIgnoreUnimplemented(false);dc.setOptions(options);dc.openProgram(currentProgram);
   for(String s:Files.readAllLines(Paths.get(a[1]))) {
    Function f=getFunctionAt(toAddr(s));if(f==null)continue;
    dc.enableDebug(out.resolve(s+".xml").toFile());
    DecompileResults r=dc.decompileFunction(f,a.length>3?Integer.parseInt(a[3]):10,monitor);
    w.println(s+"\t"+r.decompileCompleted()+"\t"+r.getErrorMessage().replace('\n',' '));w.flush();
   }
  }finally{if(dc!=null)dc.dispose();exe.set(null,previous);}
 }
}
