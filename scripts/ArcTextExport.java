// Full decompile action, C token output only: omit the large unused high-pcode graph transport.
// Args: targets new-output timeout-seconds wall-seconds [isolated-native-executable]
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.io.*;
import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.util.*;
public class ArcTextExport extends GhidraScript {
 public void run() throws Exception {
  String[] a=getScriptArgs();Path out=Paths.get(a[1]);Files.createDirectory(out);
  String mode=a.length>5?a[5]:"default";
  int timeout=Integer.parseInt(a[2]);long end=System.currentTimeMillis()+Long.parseLong(a[3])*1000;
  Field exe=DecompileProcessFactory.class.getDeclaredField("exepath");exe.setAccessible(true);Object previous=exe.get(null);
  String nativeHash="installed-baseline";
  if(a.length>4){Path p=Paths.get(a[4]).toAbsolutePath();nativeHash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p)));exe.set(null,p.toString());}
  DecompInterface dc=new DecompInterface();int attempted=0,success=0;
  List<String> targets=Files.readAllLines(Paths.get(a[0]));
  try(PrintWriter index=new PrintWriter(out.resolve("index.tsv").toFile());PrintWriter attempts=new PrintWriter(out.resolve("attempts.tsv").toFile())) {
   DecompileOptions opts=new DecompileOptions();opts.setIgnoreUnimplemented(false);opts.setMaxPayloadMBytes(256);
   if(mode.equals("no-predicate"))opts.setPredicate(false);
   else if(mode.equals("no-readonly"))opts.setRespectReadOnly(false);
   else if(mode.equals("no-double"))opts.setSimplifyDoublePrecision(false);
   else if(mode.equals("no-pointer-inference"))opts.setInferConstantPointers(false);
   else if(mode.equals("no-datatype-splitting")){opts.setSplitStructures(false);opts.setSplitArrays(false);opts.setSplitPointers(false);}
   else if(!mode.equals("default"))throw new IOException("Unknown option mode");
   dc.setOptions(opts);
   dc.toggleSyntaxTree(false);dc.toggleCCode(true);dc.setSimplificationStyle("decompile");
   if(!dc.openProgram(currentProgram))throw new IOException(dc.getLastMessage());
   index.println("address\tsize\tname\tstatus\tfile\terror");attempts.println("address\tseconds\tstatus\terror");
   for(String s:targets) {
    if(System.currentTimeMillis()>end||monitor.isCancelled()||Files.exists(out.resolve("STOP")))break;
    Function f=getFunctionAt(toAddr(s));if(f==null)throw new IOException("Missing exact entry: "+s);
    long start=System.currentTimeMillis();DecompileResults r=dc.decompileFunction(f,timeout,monitor);attempted++;
    String error=r.getErrorMessage().replace('\n',' ').replace('\t',' ');
    // decompileCompleted() tests presence of high-pcode/parameter payload, intentionally not requested.
    // A complete C token tree with no error, timeout, startup failure or cancellation is required instead.
    DecompiledFunction c=r.getDecompiledFunction();
    boolean ok=c!=null&&!c.getC().isBlank()&&error.isBlank()&&!r.isTimedOut()&&!r.isCancelled()&&!r.failedToStart();
    if(ok){success++;Files.writeString(out.resolve(f.getEntryPoint()+".c"),"/* Full Ghidra decompile action; complete C token output. High-pcode graph transport disabled.\n * Exact entry: "+f.getEntryPoint()+"\n * Analysis mode: "+mode+"\n * Native executable: "+nativeHash+"\n * Pseudocode, not original or buildable source. */\n\n"+c.getC());}
    index.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\t"+(ok?"ok":"failed")+"\t"+(ok?f.getEntryPoint()+".c":"")+"\t"+error);index.flush();
    attempts.println(f.getEntryPoint()+"\t"+(System.currentTimeMillis()-start)/1000.0+"\t"+(ok?"ok":"failed")+"\t"+error);attempts.flush();
    println("C export "+success+" / "+attempted+"; entry "+f.getEntryPoint());
   }
  }finally{dc.dispose();exe.set(null,previous);}
  Files.writeString(out.resolve("summary.json"),"{\"eligible\":"+targets.size()+",\"attempted\":"+attempted+",\"decompiled\":"+success+",\"failed\":"+(attempted-success)+",\"syntax_tree_transport\":false,\"action\":\"decompile\",\"option_mode\":\""+mode+"\",\"native_executable_sha256\":\""+nativeHash+"\",\"binary_modified\":false}");
 }
}
