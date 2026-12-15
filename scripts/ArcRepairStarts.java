// Repair analysis-only conflicts at linker-confirmed function entries.
// Does not patch executable bytes. Original function-body ranges are logged.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.*;
import java.io.*;
import java.util.*;
public class ArcRepairStarts extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs();Path out=Paths.get(args[1]);
  if(Files.exists(out))throw new IOException("Refusing existing output directory");Files.createDirectories(out);
  TreeSet<Long> starts=new TreeSet<>();for(String line:Files.readAllLines(Paths.get(args[0])))starts.add(Long.parseUnsignedLong(line.trim(),16));
  int repaired=0,failed=0,cleared=0;Set<String> affected=new TreeSet<>();
  long deadline=System.currentTimeMillis()+Long.parseLong(args[2])*1000;
  try(PrintWriter log=new PrintWriter(out.resolve("repairs.tsv").toFile());PrintWriter changes=new PrintWriter(out.resolve("body-changes.tsv").toFile())) {
   log.println("address\tstatus\tdetail");changes.println("entry\tbefore\tafter");
   for(long raw:starts) {
    if(System.currentTimeMillis()>deadline||monitor.isCancelled())break;
    Address a=toAddr(raw);if(getFunctionAt(a)!=null)continue;Long next=starts.higher(raw);
    if(next==null){failed++;continue;}
    AddressSet bounds=new AddressSet(a,toAddr(next-1));
    try {
     Data data=currentProgram.getListing().getDataContaining(a);
     if(data!=null){log.println(a+"\tclear_analysis_data\t"+data.getMinAddress()+".."+data.getMaxAddress()+" "+data.getDataType().getName());clearListing(data.getMinAddress(),data.getMaxAddress());cleared++;}
     DisassembleCommand cmd=new DisassembleCommand(a,bounds,true);cmd.enableCodeAnalysis(false);cmd.applyTo(currentProgram,monitor);
     if(getInstructionAt(a)==null){log.println(a+"\tno_instruction\t");failed++;continue;}
     AddressSet body=new AddressSet();InstructionIterator ii=currentProgram.getListing().getInstructions(bounds,true);
     while(ii.hasNext()){Instruction instruction=ii.next();if(bounds.contains(instruction.getMaxAddress()))body.add(instruction.getMinAddress(),instruction.getMaxAddress());}
     ArrayList<Function> overlaps=new ArrayList<>();Iterator<Function> it=currentProgram.getFunctionManager().getFunctionsOverlapping(body);
     while(it.hasNext())overlaps.add(it.next());
     for(Function f:overlaps) {
      if(body.contains(f.getEntryPoint())){body.delete(f.getBody());continue;}
      AddressSet before=new AddressSet(f.getBody());AddressSet after=before.subtract(body);
      if(!after.contains(f.getEntryPoint()))throw new IOException("Would remove existing entry: "+f.getEntryPoint());
      changes.println(f.getEntryPoint()+"\t"+before+"\t"+after);f.setBody(after);affected.add(f.getEntryPoint().toString());
     }
     Function f=currentProgram.getFunctionManager().createFunction(null,a,body,SourceType.ANALYSIS);
     if(f==null){failed++;log.println(a+"\tcreate_failed\t");continue;}
     f.setComment("Linker-confirmed entry recovered after correcting analysis data/overlap. Body constrained to ["+a+", "+toAddr(next)+"). No binary bytes changed.");
     repaired++;affected.add(a.toString());log.println(a+"\trepaired\t"+body.getNumAddresses());
    }catch(Exception e){failed++;log.println(a+"\t"+e.getClass().getSimpleName()+"\t"+String.valueOf(e.getMessage()).replace('\n',' ').replace('\t',' '));}
    if((repaired+failed)%100==0){log.flush();changes.flush();println("Repaired "+repaired+", failed "+failed);}
   }
  }
  int defined=0;try(PrintWriter missing=new PrintWriter(out.resolve("missing.txt").toFile())) {for(long raw:starts){if(getFunctionAt(toAddr(raw))!=null)defined++;else missing.println(Long.toHexString(raw));}}
  Files.write(out.resolve("affected-addresses.txt"),affected);
  try(PrintWriter inventory=new PrintWriter(out.resolve("functions.tsv").toFile())){inventory.println("address\tsize\tname\tsignature");for(Function f:currentProgram.getFunctionManager().getFunctions(true))inventory.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\t"+f.getSignature());}
  String result="{\"linker_starts\":"+starts.size()+",\"defined\":"+defined+",\"repaired\":"+repaired+",\"failed\":"+failed+",\"cleared_analysis_data\":"+cleared+",\"affected_addresses\":"+affected.size()+"}";Files.writeString(out.resolve("summary.json"),result);println(result);
 }
}
