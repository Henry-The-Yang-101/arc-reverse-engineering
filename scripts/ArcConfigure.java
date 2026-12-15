// Configure a bounded initial analysis; exported artifacts state its limitations.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import java.util.Map;
public class ArcConfigure extends GhidraScript {
 public void run() throws Exception {
  Map<String,String> options=getCurrentAnalysisOptionsAndValues(currentProgram);
  for(String key:options.keySet()) {
   if(key.equals("Decompiler Parameter ID") || key.equals("Stack") || key.equals("Decompiler Switch Analysis") || key.equals("Aggressive Instruction Finder")) setAnalysisOption(currentProgram,key,"false");
  }
  println("Analysis options: "+getCurrentAnalysisOptionsAndValues(currentProgram));
 }
}
