// Define missing functions at linker-provided starts in the copied ARM64 app.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.io.*;
import java.util.*;
public class ArcCompleteStarts extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs();Path out=Paths.get(args[1]);
  if(Files.exists(out))throw new IOException("Refusing existing output directory: "+out);
  Files.createDirectories(out);TreeSet<Long> starts=new TreeSet<>();
  for(String l:Files.readAllLines(Paths.get(args[0])))starts.add(Long.parseUnsignedLong(l.trim(),16));
  int created=0,existing=0,overlap=0,failed=0,visited=0;
  long deadline=System.currentTimeMillis()+Long.parseLong(args[2])*1000;
  try(PrintWriter log=new PrintWriter(out.resolve("definitions.tsv").toFile())) {
   log.println("address\tstatus\tdetail");
   for(long raw:starts) {
    if(System.currentTimeMillis()>deadline||monitor.isCancelled())break;
    visited++;Address a=toAddr(raw);
    if(getFunctionAt(a)!=null){existing++;continue;}
    Function contains=getFunctionContaining(a);
    if(contains!=null){overlap++;log.println(a+"\toverlap\t"+contains.getEntryPoint());continue;}
    Long next=starts.higher(raw);
    if(next==null){failed++;log.println(a+"\tlast_start\tno_verified_end");continue;}
    try {
     DisassembleCommand command=new DisassembleCommand(a,new AddressSet(a,toAddr(next-1)),true);
     command.enableCodeAnalysis(false);command.applyTo(currentProgram,monitor);
     Function f=createFunction(a,null);
     if(f!=null){created++;log.println(a+"\tcreated\t"+f.getBody().getNumAddresses());}
     else {failed++;CodeUnit u=currentProgram.getListing().getCodeUnitContaining(a);log.println(a+"\tfailed\t"+(u==null?"no_code_unit":u.toString().replace('\t',' ').replace('\n',' ')));}
    }catch(Exception ex){failed++;log.println(a+"\t"+ex.getClass().getSimpleName()+"\t"+String.valueOf(ex.getMessage()).replace('\t',' ').replace('\n',' '));}
    if((created+failed)%1000==0){log.flush();println("Created "+created+", failures "+failed+", overlaps "+overlap+", visited "+visited);}
   }
  }
  try(PrintWriter inventory=new PrintWriter(out.resolve("functions.tsv").toFile())) {
   inventory.println("address\tsize\tname\tsignature");
   for(Function f:currentProgram.getFunctionManager().getFunctions(true))inventory.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\t"+f.getSignature());
  }
  String summary="{\"linker_starts\":"+starts.size()+",\"visited\":"+visited+",\"new_functions\":"+created+",\"already_defined\":"+existing+",\"overlap_skipped\":"+overlap+",\"failures\":"+failed+",\"project_functions\":"+currentProgram.getFunctionManager().getFunctionCount()+"}";
  Files.writeString(out.resolve("summary.json"),summary);println(summary);
 }
}
