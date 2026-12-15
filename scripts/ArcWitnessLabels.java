// Attach independently verified Swift witness mappings to the workspace project.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.nio.file.*;
public class ArcWitnessLabels extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs();int attached=0,renamed=0,missing=0;
  for(String line:Files.readAllLines(Paths.get(args[0]))) {
   String[] r=line.split("\t",2);if(r.length<2)continue;
   Function f=getFunctionAt(toAddr(r[0]));if(f==null){missing++;continue;}
   String label="Recovered Swift witness mappings (metadata, not inferred source names):\n"+r[1];
   String previous=f.getComment();if(previous==null||!previous.contains("Recovered Swift witness mappings"))f.setComment(label+(previous==null?"":"\n\n"+previous));
   attached++;
   if(f.getName().startsWith("FUN_")&&!r[1].contains(" | ")){
    String n=r[1].replaceAll("[^A-Za-z0-9_]","_").replaceAll("_+","_");
    if(n.length()>150)n=n.substring(0,150);
    f.setName("wr_"+n+"__"+r[0],SourceType.ANALYSIS);renamed++;
   }
  }
  String summary="{\"attached_functions\":"+attached+",\"named_unambiguous_witnesses\":"+renamed+",\"not_defined_in_ghidra\":"+missing+"}";
  Files.writeString(Paths.get(args[1]),summary);println(summary);
 }
}
