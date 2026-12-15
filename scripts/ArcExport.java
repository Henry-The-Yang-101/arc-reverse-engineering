// Export function inventory and a bounded sample of feature-related pseudocode.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
public class ArcExport extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs(); Path out=Paths.get(args[0]);Files.createDirectories(out);
  try(PrintWriter w=new PrintWriter(out.resolve("functions.tsv").toFile())) {
   w.println("address\tsize\tname\tsignature");
   for(Function f:currentProgram.getFunctionManager().getFunctions(true))w.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\t"+f.getSignature());
  }
  LinkedHashMap<Function,String> selected=new LinkedHashMap<>();
  for(String line:Files.readAllLines(Paths.get(args[1]))) {
   String[] row=line.split("\t",2);if(row.length<2)continue;
   Address a=toAddr(row[0]);Function f=getFunctionAt(a);if(f==null)f=getFunctionContaining(a);
   if(f!=null)selected.putIfAbsent(f,row[1]);
   ReferenceIterator refs=currentProgram.getReferenceManager().getReferencesTo(a);
   int limit=0;
   while(refs.hasNext() && limit++<20) {
    Function caller=getFunctionContaining(refs.next().getFromAddress());
    if(caller!=null)selected.putIfAbsent(caller,"xref_to_"+row[1]);
   }
  }
  // Include immediate implementation calls behind Objective-C/Swift bridge thunks.
  ArrayList<Function> seeds=new ArrayList<>(selected.keySet());
  try(PrintWriter edges=new PrintWriter(out.resolve("calls.tsv").toFile())) {
   edges.println("caller\tcallee\tcallee_name");
   for(Function f:seeds) {
    for(Function called:f.getCalledFunctions(monitor)) {
     edges.println(f.getEntryPoint()+"\t"+called.getEntryPoint()+"\t"+called.getName());
     if(!called.isExternal() && !called.isThunk())selected.putIfAbsent(called,"called_by_"+f.getEntryPoint());
    }
   }
  }
  DecompInterface decomp=new DecompInterface();decomp.openProgram(currentProgram);
  long deadline=System.currentTimeMillis()+(args.length>3?Long.parseLong(args[3])*1000:300000);int success=0,attempted=0;
  try(PrintWriter w=new PrintWriter(out.resolve("decompiled-index.tsv").toFile())) {
   w.println("address\tname\treason\tstatus\tfile");
   for(Map.Entry<Function,String> item:selected.entrySet()) {
    if(attempted>=(args.length>2?Integer.parseInt(args[2]):500) || System.currentTimeMillis()>deadline || monitor.isCancelled())break;
    Function f=item.getKey();attempted++;DecompileResults r=decomp.decompileFunction(f,8,monitor);
    String file=f.getEntryPoint()+".c";
    if(r.decompileCompleted() && r.getDecompiledFunction()!=null) {
     String header="/* Ghidra pseudocode, not original/rebuildable C or Swift.\n * Address: "+f.getEntryPoint()+"\n * Selection: "+item.getValue()+"\n */\n\n";
     Files.writeString(out.resolve(file),header+r.getDecompiledFunction().getC());success++;
     w.println(f.getEntryPoint()+"\t"+f.getName()+"\t"+item.getValue()+"\tok\t"+file);
    } else w.println(f.getEntryPoint()+"\t"+f.getName()+"\t"+item.getValue()+"\t"+r.getErrorMessage().replace('\n',' ')+"\t");
    w.flush();if(attempted%20==0)println("Exported "+success+" / "+attempted);
   }
  }finally{decomp.dispose();}
  Files.writeString(out.resolve("summary.json"),"{\"functions\":"+currentProgram.getFunctionManager().getFunctionCount()+",\"candidates\":"+selected.size()+",\"attempted\":"+attempted+",\"decompiled\":"+success+"}");
  println("Export complete: "+success+" decompiled from "+attempted+" attempts");
 }
}
