// Recover missing Swift witness functions only at verified LC_FUNCTION_STARTS.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.io.*;
import java.util.*;
public class ArcCompleteWitnesses extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs();TreeSet<Long> starts=new TreeSet<>();
  for(String l:Files.readAllLines(Paths.get(args[0])))starts.add(Long.parseUnsignedLong(l.trim(),16));
  int created=0,existing=0,overlaps=0,failures=0;long deadline=System.currentTimeMillis()+180000;
  try(PrintWriter log=new PrintWriter(Paths.get(args[2]).toFile())) {
   log.println("address\tstatus\tlabel");
   for(String line:Files.readAllLines(Paths.get(args[1]))) {
    if(System.currentTimeMillis()>deadline||monitor.isCancelled())break;
    String[] r=line.split("\t",2);long raw=Long.parseUnsignedLong(r[0],16);Address a=toAddr(r[0]);
    if(!starts.contains(raw))throw new IOException("Not in linker function table: "+a);
    if(getFunctionAt(a)!=null){existing++;continue;}
    Function contains=getFunctionContaining(a);
    if(contains!=null){overlaps++;log.println(a+"\tinside_"+contains.getEntryPoint()+"\t"+r[1]);continue;}
    Long next=starts.higher(raw);if(next==null){failures++;continue;}
    try {
     DisassembleCommand cmd=new DisassembleCommand(a,new AddressSet(a,toAddr(next-1)),true);cmd.enableCodeAnalysis(false);cmd.applyTo(currentProgram,monitor);
     Function f=createFunction(a,null);
     if(f!=null){created++;log.println(a+"\tcreated\t"+r[1]);}else{failures++;log.println(a+"\tno_function\t"+r[1]);}
    }catch(Exception ex){failures++;log.println(a+"\t"+ex.getClass().getSimpleName()+"\t"+r[1]);}
    if((created+failures)%500==0){log.flush();println("Witness functions created: "+created+", overlaps: "+overlaps);}
   }
  }
  String result="{\"new_functions\":"+created+",\"already_defined\":"+existing+",\"overlap_skipped\":"+overlaps+",\"failures\":"+failures+"}";
  Files.writeString(Paths.get(args[3]),result);println(result);
 }
}
