// Incremental bulk decompilation. Input is the saved workspace project only.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
public class ArcBulkExport extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs();Path out=Paths.get(args[0]);
  if(Files.exists(out))throw new IOException("Refusing existing output directory: "+out);
  Files.createDirectories(out);Set<String> skip=new HashSet<>();
  for(String line:Files.readAllLines(Paths.get(args[1])))skip.add(Long.toUnsignedString(Long.parseUnsignedLong(line.trim().replaceFirst("^0x",""),16),16));
  Set<String> include=null;
  if(args.length>4){include=new HashSet<>();for(String line:Files.readAllLines(Paths.get(args[4])))include.add(Long.toUnsignedString(Long.parseUnsignedLong(line.split("\t",2)[0].replaceFirst("^0x",""),16),16));}
  int max=Integer.parseInt(args[2]);long started=System.currentTimeMillis(),deadline=started+Long.parseLong(args[3])*1000;
  int functionTimeout=args.length>5?Integer.parseInt(args[5]):4;
  List<Function> queue=new ArrayList<>();int shortSkipped=0;
  for(Function f:currentProgram.getFunctionManager().getFunctions(true)) {
   String key=Long.toUnsignedString(f.getEntryPoint().getOffset(),16);
   if(skip.contains(key)||f.isExternal()||(include==null&&f.isThunk()))continue;
   if(include!=null&&!include.contains(key))continue;
   if(include==null&&f.getBody().getNumAddresses()<20){shortSkipped++;continue;}
   queue.add(f);
  }
  if(args.length>6&&args[6].equals("size"))queue.sort(Comparator.comparingLong((Function f)->f.getBody().getNumAddresses()).thenComparing(f->f.getEntryPoint()));
  DecompInterface decomp=new DecompInterface();decomp.openProgram(currentProgram);
  int tried=0,ok=0,failed=0;long bytes=0;PrintWriter chunk=null;
  try(PrintWriter index=new PrintWriter(out.resolve("index.tsv").toFile())) {
   index.println("address\tsize\tname\tstatus\tfile\terror");
   for(Function f:queue) {
    if(tried>=max||System.currentTimeMillis()>deadline||monitor.isCancelled()||bytes>700L*1024*1024)break;
    String filename=String.format("pseudocode-%04d.c",ok/1000);
    if(ok%1000==0 && (chunk==null||tried==0))chunk=new PrintWriter(out.resolve(filename).toFile());
    tried++;DecompileResults result=decomp.decompileFunction(f,functionTimeout,monitor);
    if(result.decompileCompleted() && result.getDecompiledFunction()!=null) {
     String code="\n/* ARC RECOVERY: "+f.getEntryPoint()+" | "+f.getName()+" | "+f.getBody().getNumAddresses()+" bytes\n   Ghidra pseudocode. Not original source or a compilable translation unit. */\n"+result.getDecompiledFunction().getC();
     chunk.println(code);bytes+=code.length();ok++;
     index.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\tok\t"+filename+"\t");
     if(ok%1000==0){chunk.close();chunk=null;}
    } else {failed++;index.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\tfailed\t\t"+String.valueOf(result.getErrorMessage()).replace('\n',' ').replace('\t',' '));}
    if(tried%250==0){index.flush();if(chunk!=null)chunk.flush();println("Bulk progress: "+ok+" successful / "+tried+" attempted in "+((System.currentTimeMillis()-started)/1000)+"s");}
   }
  }finally{if(chunk!=null)chunk.close();decomp.dispose();}
  String summary="{\"eligible\":"+queue.size()+",\"previous_addresses_excluded\":"+skip.size()+",\"short_functions_skipped\":"+shortSkipped+",\"attempted\":"+tried+",\"decompiled\":"+ok+",\"failed\":"+failed+",\"output_characters\":"+bytes+",\"elapsed_seconds\":"+((System.currentTimeMillis()-started)/1000)+"}";
  Files.writeString(out.resolve("summary.json"),summary);println(summary);
 }
}
