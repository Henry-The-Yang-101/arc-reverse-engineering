// Attach metadata-derived type-accessor names without inventing signatures.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.*;
import java.util.*;
public class ArcMetadataLabels extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs();Map<String,List<String>> groups=new LinkedHashMap<>();
  for(String line:Files.readAllLines(Paths.get(args[0]))) {
   String[] r=line.split("\t",2);if(r.length<2||r[0].equals("address"))continue;
   groups.computeIfAbsent(r[0],a->new ArrayList<>()).add(r[1]);
  }
  int attached=0,renamed=0,missing=0;
  for(Map.Entry<String,List<String>> item:groups.entrySet()) {
   Function f=getFunctionAt(toAddr(item.getKey()));if(f==null){missing++;continue;}
   String marker="Recovered type metadata accessor associations:";
   String previous=f.getComment();String labels=String.join("\n",item.getValue());
   if(previous==null||!previous.contains(marker))f.setComment(marker+"\n"+labels+(previous==null?"":"\n\n"+previous));
   attached++;
   if(f.getName().startsWith("FUN_")&&item.getValue().size()==1&&!labels.contains(" | ")) {
    String name=labels.replaceAll("[^A-Za-z0-9_]","_").replaceAll("_+","_");if(name.length()>150)name=name.substring(0,150);
    f.setName("md_"+name+"__"+item.getKey(),SourceType.ANALYSIS);renamed++;
   }
  }
  String result="{\"attached\":"+attached+",\"renamed\":"+renamed+",\"missing\":"+missing+"}";Files.writeString(Paths.get(args[1]),result);println(result);
 }
}
