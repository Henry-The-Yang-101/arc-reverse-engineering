// Two evidence-backed Swift packed-stack model experiments, rolled back after export.
// Outputs remain experimental until checked against the observed incoming stack reads.
// Args: extension-xml new-output-directory
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.database.SpecExtension;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.io.*;
import java.util.*;
import java.security.MessageDigest;
public class ArcPackedStackFinish extends GhidraScript {
 String state(Function f) throws Exception {
  StringBuilder s=new StringBuilder(f.getEntryPoint()+"|"+f.getBody()+"|"+f.getCallingConventionName()+"|"+f.getSignatureSource()+"|"+f.getSignature()+"|"+f.hasCustomVariableStorage()+"|"+f.getReturn().getVariableStorage());
  for(Parameter p:f.getParameters())s.append("|"+p+"|"+p.getVariableStorage());
  MessageDigest md=MessageDigest.getInstance("SHA-256");
  for(Instruction i:currentProgram.getListing().getInstructions(f.getBody(),true))md.update(i.getBytes());
  return s+"|"+HexFormat.of().formatHex(md.digest());
 }
 public void run() throws Exception {
  if(!currentProgram.getExecutableSHA256().equalsIgnoreCase("7ccae304d77df9e9a06cc3b8f9a9aaa78b5f3cd2be52145f4f520c265fdf742d"))throw new IOException("Wrong binary");
  String model="__arc_swift_packed_stack_004";String[] args=getScriptArgs();
  String xml=Files.readString(Paths.get(args[0]));Path out=Paths.get(args[1]);Files.createDirectory(out);
  SpecExtension ext=new SpecExtension(currentProgram);var doc=ext.testExtensionDocument(xml);
  if(!doc.getFormalName().equals(model)||currentProgram.getCompilerSpec().getCallingConvention(model)!=null)throw new IOException("Model mismatch or already installed");
  long[] entries={0x1004e9584L,0x1007c1374L,0x100d896a0L,0x101064780L};ArrayList<String> before=new ArrayList<>();
  for(long a:entries){Function f=getFunctionAt(toAddr(a));if(f==null||!"unknown".equals(f.getCallingConventionName()))throw new IOException("Function absent or convention locked");before.add(state(f));}
  String defaultBefore=currentProgram.getCompilerSpec().getDefaultCallingConvention().getName();
  int tx=currentProgram.startTransaction("Temporary packed stack evaluation model");
  int successes=0;DecompInterface dc=null;
  try(PrintWriter index=new PrintWriter(out.resolve("index.tsv").toFile());PrintWriter modes=new PrintWriter(out.resolve("attempts.tsv").toFile())) {
   index.println("address\tsize\tname\tstatus\tfile\terror");modes.println("address\tmode\tstatus\terror");
   ext.addReplaceCompilerSpecExtension(xml,monitor);
   for(String mode:new String[]{"baseline","packed-stack-align-1"}) {
    dc=new DecompInterface();DecompileOptions options=new DecompileOptions();options.setIgnoreUnimplemented(false);
    if(!mode.equals("baseline"))options.setProtoEvalModel(model);
    dc.setOptions(options);if(!dc.openProgram(currentProgram))throw new IOException(dc.getLastMessage());
    for(long a:entries) {
     Function f=getFunctionAt(toAddr(a));DecompileResults r=dc.decompileFunction(f,30,monitor);
     boolean ok=r.decompileCompleted()&&r.getDecompiledFunction()!=null;
     String error=r.getErrorMessage().replace('\n',' ').replace('\t',' ');
     modes.println(f.getEntryPoint()+"\t"+mode+"\t"+(ok?"ok":"failed")+"\t"+error);modes.flush();
     if(ok)Files.writeString(out.resolve(mode+"-"+f.getEntryPoint()+".c"),"/* Ghidra pseudocode, not original source. Evaluation model: "+mode+". Only current-function Swift stack allocation alignment changes from 4 to 1; original signature is unknown. */\n"+r.getDecompiledFunction().getC());
     if(!mode.equals("baseline")){if(ok)successes++;index.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\t"+(ok?"ok":"failed")+"\t"+(ok?mode+"-"+f.getEntryPoint()+".c":"")+"\t"+error);}
    }
    dc.dispose();dc=null;
   }
  }finally {
   if(dc!=null)dc.dispose();
   // Headless scripts own an outer transaction: an inner rollback can leave the cached extension.
   // No function was assigned this model; explicitly remove this temporary option before rollback.
   if(currentProgram.getCompilerSpec().getCallingConvention(model)!=null)
    ext.removeCompilerSpecExtension(doc.getOptionName(),monitor);
   currentProgram.endTransaction(tx,false);
  }
  if(currentProgram.getCompilerSpec().getCallingConvention(model)!=null)throw new IOException("Rollback did not remove model");
  if(!currentProgram.getCompilerSpec().getDefaultCallingConvention().getName().equals(defaultBefore))throw new IOException("Default changed");
  for(int i=0;i<entries.length;i++)if(!state(getFunctionAt(toAddr(entries[i]))).equals(before.get(i)))throw new IOException("Function changed");
  Files.write(out.resolve("function-state.txt"),before);
  Files.writeString(out.resolve("summary.json"),"{\"attempted\":4,\"decompiled\":"+successes+",\"rollback_verified\":true,\"binary_modified\":false,\"model\":\""+model+"\"}");
  println("Packed-stack exports="+successes+"; rollback verified");
 }
}
