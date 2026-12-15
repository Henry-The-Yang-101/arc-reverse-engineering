// Read-only diagnostics of exact known entries; never changes analysis or binary bytes.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.nio.file.*;
import java.io.*;
import java.util.*;
public class ArcInspectEntries extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs();Path out=Paths.get(args[1]);Files.createDirectory(out);
  for(String target:Files.readAllLines(Paths.get(args[0]))) {
   Function f=getFunctionAt(toAddr(target));if(f==null)continue;
   try(PrintWriter w=new PrintWriter(out.resolve(target+".txt").toFile())) {
    w.println("Entry="+f.getEntryPoint()+" name="+f.getName()+" convention="+f.getCallingConventionName()+" source="+f.getSignatureSource()+" signature="+f.getSignature()+" body="+f.getBody()+" thunk="+f.isThunk()+" inline="+f.isInline()+" noreturn="+f.hasNoReturn());
    for(Parameter p:f.getParameters())w.println("PARAM "+p+" "+p.getVariableStorage());
    int n=0;
    for(Instruction ins:currentProgram.getListing().getInstructions(f.getBody(),true)) {
     if(n++<300||ins.getFlowType().isJump()||ins.getFlowType().isCall()||ins.getFlowType().isTerminal())w.println(ins.getAddress()+" "+HexFormat.of().formatHex(ins.getBytes())+" "+ins+" flow="+ins.getFlowType()+" override="+ins.getFlowOverride());
     for(Reference r:ins.getReferencesFrom())if(r.getReferenceType().isFlow()) {
      Function dst=getFunctionAt(r.getToAddress());
      w.println(" -> "+r+ (dst==null?" no function":" name="+dst.getName()+" noreturn="+dst.hasNoReturn()+" inline="+dst.isInline()+" signature="+dst.getSignature()));
     }
    }
   }
  }
 }
}
