// Compare baseline C-only decompile output with the isolated collision-codec repair.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.io.*;
import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.util.*;
public class ArcCompareNative extends GhidraScript {
 public void run() throws Exception {
  String[] a=getScriptArgs();Path out=Paths.get(a[2]);Files.createDirectory(out);
  Field exe=DecompileProcessFactory.class.getDeclaredField("exepath");exe.setAccessible(true);Object old=exe.get(null);
  List<String> targets=Files.readAllLines(Paths.get(a[1]));Map<String,String> baseline=new HashMap<>();
  String hash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(Paths.get(a[0]))));
  int recovered=0,equal=0,changed=0,success=0;
  try(PrintWriter index=new PrintWriter(out.resolve("index.tsv").toFile());PrintWriter results=new PrintWriter(out.resolve("comparison.tsv").toFile())) {
   index.println("address\tsize\tname\tstatus\tfile\terror");results.println("address\tmode\tstatus\terror");
   for(int mode=0;mode<2;mode++) {
    exe.set(null,mode==0?old:Paths.get(a[0]).toAbsolutePath().toString());DecompInterface dc=new DecompInterface();
    try {
     DecompileOptions options=new DecompileOptions();options.setIgnoreUnimplemented(false);dc.setOptions(options);dc.toggleSyntaxTree(false);dc.openProgram(currentProgram);
     for(String s:targets) {
      Function f=getFunctionAt(toAddr(s));DecompileResults r=dc.decompileFunction(f,30,monitor);DecompiledFunction c=r.getDecompiledFunction();
      String error=r.getErrorMessage().replace('\n',' ').replace('\t',' ');
      boolean ok=c!=null&&error.isBlank()&&!r.isTimedOut()&&!r.isCancelled()&&!r.failedToStart();
      results.println(s+"\t"+(mode==0?"baseline":"extended-collision-codec")+"\t"+(ok?"ok":"failed")+"\t"+error);results.flush();
      if(mode==0){if(ok)baseline.put(s,c.getC());continue;}
      if(ok){success++;if(baseline.containsKey(s)){if(baseline.get(s).equals(c.getC()))equal++;else changed++;}else recovered++;
       Files.writeString(out.resolve(s+".c"),"/* Ghidra pseudocode, not original source.\n * Exact entry: "+s+"\n * Private export-only collision hash codec, up to 64 SIMD lanes.\n * Every fallback hash is checked by lookup against its exact original Varnode.\n * Complete C decompile output; high-pcode transport omitted. Native SHA256: "+hash+" */\n\n"+c.getC());}
      index.println(s+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\t"+(ok?"ok":"failed")+"\t"+(ok?s+".c":"")+"\t"+error);index.flush();
     }
    }finally{dc.dispose();}
   }
  }finally{exe.set(null,old);}
  Files.writeString(out.resolve("summary.json"),"{\"attempted\":"+targets.size()+",\"decompiled\":"+success+",\"newly_recovered\":"+recovered+",\"baseline_successes\":"+baseline.size()+",\"baseline_identical\":"+equal+",\"baseline_changed\":"+changed+",\"native_sha256\":\""+hash+"\",\"binary_modified\":false}");
  if(changed!=0||equal!=baseline.size())throw new IOException("Baseline regression");
 }
}
