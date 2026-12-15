// Full decompile action, ptrarith presentation rewrite disabled to avoid proven ptrarith/ptrsubundo cycle.
// Evidence: recovered/ArcCore/action-diagnostic-014 and -015. Integer address arithmetic is retained.
// Args: targets new-output timeout-seconds wall-seconds [isolated-native-executable]
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import static ghidra.program.model.pcode.ElementId.*;
import static ghidra.program.model.pcode.AttributeId.*;
import java.nio.file.*;
import java.io.*;
import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.util.*;
public class ArcRuleExport extends GhidraScript {
 static class RuleInterface extends DecompInterface {
  public void disablePointerRendering()throws Exception {
   // Native OptionToggleRule: disable the integer-to-pointer rendering rewrite only.
   // Type recovery, call analysis, CFG, and the full decompile action remain enabled.
   verifyProcess();
   baseEncodingSet.mainQuery.clear();Encoder e=baseEncodingSet.mainQuery;
   e.openElement(ELEM_OPTIONSLIST);e.openElement(ELEM_TOGGLERULE);
   e.openElement(ELEM_PARAM1);e.writeString(ATTRIB_CONTENT,"ptrarith");e.closeElement(ELEM_PARAM1);
   e.openElement(ELEM_PARAM2);e.writeString(ATTRIB_CONTENT,"off");e.closeElement(ELEM_PARAM2);
   e.closeElement(ELEM_TOGGLERULE);e.closeElement(ELEM_OPTIONSLIST);
   decompProcess.sendCommand1Param("setOptions",baseEncodingSet.mainQuery,stringResponse);
   if(!stringResponse.toString().equals("t"))throw new IOException("Rule option rejected");
  }
 }
 public void run() throws Exception {
  String[] a=getScriptArgs();Path out=Paths.get(a[1]);Files.createDirectory(out);
  String mode="no-ptrarith-rendering";
  int timeout=Integer.parseInt(a[2]);long end=System.currentTimeMillis()+Long.parseLong(a[3])*1000;
  Field exe=DecompileProcessFactory.class.getDeclaredField("exepath");exe.setAccessible(true);Object previous=exe.get(null);
  String nativeHash="installed-baseline";
  if(a.length>4){Path p=Paths.get(a[4]).toAbsolutePath();nativeHash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p)));exe.set(null,p.toString());}
  RuleInterface dc=new RuleInterface();int attempted=0,success=0;
  List<String> targets=Files.readAllLines(Paths.get(a[0]));
  try(PrintWriter index=new PrintWriter(out.resolve("index.tsv").toFile());PrintWriter attempts=new PrintWriter(out.resolve("attempts.tsv").toFile())) {
   DecompileOptions opts=new DecompileOptions();opts.setIgnoreUnimplemented(false);opts.setMaxPayloadMBytes(256);
   dc.setOptions(opts);
   dc.toggleSyntaxTree(false);dc.toggleCCode(true);dc.setSimplificationStyle("decompile");
   if(!dc.openProgram(currentProgram))throw new IOException(dc.getLastMessage());
   index.println("address\tsize\tname\tstatus\tfile\terror");attempts.println("address\tseconds\tstatus\terror");
   for(String s:targets) {
    if(System.currentTimeMillis()>end||monitor.isCancelled()||Files.exists(out.resolve("STOP")))break;
    Function f=getFunctionAt(toAddr(s));if(f==null)throw new IOException("Missing exact entry: "+s);
    dc.disablePointerRendering();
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
