// Evidence-bounded engine entry definition. No whole-program auto-analysis.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.io.*;
public class ArcDefineTargets extends GhidraScript {
 public void run() throws Exception {
  if(currentProgram==null||!currentProgram.getName().equals("ArcCore.arm64"))throw new IllegalStateException("Expected copied ArcCore program");
  String[] args=getScriptArgs();Path out=Paths.get(args[1]);
  if(Files.exists(out))throw new IOException("Refusing existing output directory");Files.createDirectories(out);
  long deadline=System.currentTimeMillis()+Long.parseLong(args[2])*1000;int visited=0,created=0,existing=0,overlap=0,failed=0;
  try(PrintWriter log=new PrintWriter(out.resolve("definitions.tsv").toFile())) {
   log.println("address\tstatus\tdetail");
   for(String line:Files.readAllLines(Paths.get(args[0]))) {
    if(System.currentTimeMillis()>deadline||monitor.isCancelled())break;
    String[] row=line.split("\t",3);Address a=toAddr(row[0]),last=toAddr(row[1]).subtract(1);visited++;
    if(getFunctionAt(a)!=null){existing++;continue;}
    Function owner=getFunctionContaining(a);if(owner!=null){overlap++;log.println(a+"\toverlap\t"+owner.getEntryPoint());continue;}
    try {
     DisassembleCommand cmd=new DisassembleCommand(a,new AddressSet(a,last),true);cmd.enableCodeAnalysis(false);cmd.applyTo(currentProgram,monitor);
     Function f=createFunction(a,null);
     if(f==null){failed++;log.println(a+"\tfailed\t");}
     else {created++;f.setComment("ArcCore entry candidate from "+args[0]+". Evidence label: "+(row.length>2?row[2]:"unspecified")+". Disassembly bound "+a+".."+last+" is an analysis span, not proven complete function length. Consult the supplied inventory's confidence/provenance; executable entries need not correspond one-to-one to original source functions.");log.println(a+"\tcreated\t"+f.getBody().getNumAddresses());}
    }catch(Exception e){failed++;log.println(a+"\t"+e.getClass().getSimpleName()+"\t"+String.valueOf(e.getMessage()).replace('\n',' ').replace('\t',' '));}
    if((created+failed)%1000==0){log.flush();println("Defined "+created+"; visited "+visited+"; overlaps "+overlap+"; failed "+failed);}
   }
  }
  try(PrintWriter inventory=new PrintWriter(out.resolve("functions.tsv").toFile())){inventory.println("address\tsize\tname\tsignature");for(Function f:currentProgram.getFunctionManager().getFunctions(true))inventory.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\t"+f.getSignature());}
  String result="{\"visited\":"+visited+",\"new_functions\":"+created+",\"already_defined\":"+existing+",\"overlap_skipped\":"+overlap+",\"failures\":"+failed+",\"project_functions\":"+currentProgram.getFunctionManager().getFunctionCount()+"}";Files.writeString(out.resolve("summary.json"),result);println(result);
 }
}
