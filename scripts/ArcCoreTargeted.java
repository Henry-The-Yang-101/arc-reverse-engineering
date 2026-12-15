// Bounded disassembly/decompilation of Objective-C bridge methods in ArcCore.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.nio.file.*;
import java.io.*;
import java.util.*;
public class ArcCoreTargeted extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs();Path out=Paths.get(args[0]);Files.createDirectories(out);
  long end=System.currentTimeMillis()+180000;int attempted=0,created=0,ok=0,trimmed=0;
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter w=new PrintWriter(out.resolve("index.tsv").toFile())) {
   w.println("address\tname\tdisassembly_end_exclusive\tstatus\tfile\tbody_trimmed");
   for(String line:Files.readAllLines(Paths.get(args[1]))) {
    if(System.currentTimeMillis()>end||monitor.isCancelled())break;
    String[] r=line.split("\t",3);Address a=toAddr(r[0]),last=toAddr(r[1]).subtract(1);String name=r[2];attempted++;
    try {
     DisassembleCommand cmd=new DisassembleCommand(a,new AddressSet(a,last),true);cmd.enableCodeAnalysis(false);cmd.applyTo(currentProgram,monitor);
     Function f=getFunctionAt(a);
     if(f==null){f=createFunction(a,"bridge_"+name.replaceAll("[^A-Za-z0-9_]","_"));if(f!=null)created++;}
     if(f==null){w.println(a+"\t"+name+"\t"+r[1]+"\tno_function\t");continue;}
     // Ghidra's function creator may follow already-disassembled fallthrough past
     // the requested range (notably after unresolved no-return unwind calls).
     AddressSet bounded=f.getBody().intersect(new AddressSet(a,last));
     boolean changed=bounded.getNumAddresses()!=f.getBody().getNumAddresses();
     if(changed){f.setBody(bounded);trimmed++;}
     try(PrintWriter asm=new PrintWriter(out.resolve(a+".asm").toFile())) {
      InstructionIterator ins=currentProgram.getListing().getInstructions(f.getBody(),true);
      while(ins.hasNext()){Instruction i=ins.next();asm.println(i.getAddress()+"\t"+i);}
     }
     dc.flushCache();DecompileResults result=dc.decompileFunction(f,4,monitor);
     if(result.decompileCompleted()&&result.getDecompiledFunction()!=null){
      String file=a+".c";
      Files.writeString(out.resolve(file),"/* ArcCore ARM64 bridge pseudocode.\n   Metadata: "+name+"\n   Function body constrained to ["+a+", "+r[1]+").\n   No whole-engine analysis; incomplete types/flow possible.\n   Out-of-range body removed: "+changed+". See matching .asm for machine instructions. */\n"+result.getDecompiledFunction().getC());
      w.println(a+"\t"+name+"\t"+r[1]+"\tok\t"+file+"\t"+changed);ok++;
     }else w.println(a+"\t"+name+"\t"+r[1]+"\tdecompile_failed\t");
    }catch(Exception ex){w.println(a+"\t"+name+"\t"+r[1]+"\t"+ex.getClass().getSimpleName()+"\t");}
    if(attempted%25==0){w.flush();println("Core bridge: "+ok+" / "+attempted);}
   }
  }finally{dc.dispose();}
  Files.writeString(out.resolve("summary.json"),"{\"attempted\":"+attempted+",\"created_functions\":"+created+",\"decompiled\":"+ok+",\"bodies_constrained\":"+trimmed+",\"whole_engine_analyzed\":false}");
 }
}
