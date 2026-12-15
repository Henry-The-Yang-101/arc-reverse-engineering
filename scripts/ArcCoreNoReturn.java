// Model two no-return libc/unwind import stubs, verified against chained bindings.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
public class ArcCoreNoReturn extends GhidraScript {
 public void run() throws Exception {
  if(!currentProgram.getName().equals("ArcCore.arm64"))throw new IllegalStateException("Wrong program");
  if(getInt(toAddr("0c0a6f80"))!=0xd0009870||getInt(toAddr("0c0a6f84"))!=0xf9400a10||
     getInt(toAddr("0c0a7058"))!=0xb0009870||getInt(toAddr("0c0a705c"))!=0xf9405610)
   throw new IllegalStateException("Import stubs differ from verified ArcCore build");
  for(String a:new String[]{"0c0a6f80","0c0a7058"}) {
   Function f=getFunctionAt(toAddr(a));
   if(f==null){disassemble(toAddr(a));f=createFunction(toAddr(a),null);}
   if(f==null)throw new IllegalStateException("Missing verified import stub: "+a);
   f.setNoReturn(true);
   println("Marked verified no-return import stub: "+a+" "+f.getName());
  }
 }
}
