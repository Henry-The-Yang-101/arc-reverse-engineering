// Guarded metadata-range switch and leaf tail-dispatch models. No binary edits.
// Args: NEW evidence JSON. See evidence/core-switch-proof-015.json and dispatch assembly.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
public class ArcCoreFinalSwitches extends GhidraScript {
 String hash(long start,int size)throws Exception {byte[] b=new byte[size];currentProgram.getMemory().getBytes(toAddr(start),b);return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
 public void run()throws Exception {
  if(!currentProgram.getExecutableSHA256().equalsIgnoreCase("2c9d6b7734e18f67212f13fd82de8b13fef2373c61ac47178453c84f4077fec2"))throw new Exception("Wrong binary");
  Path out=Paths.get(getScriptArgs()[0]);if(Files.exists(out))throw new Exception("Existing evidence");
  long[] entries={0x1a87600L,0x8bd3decL},ends={0x1ad0adcL,0x8bd3ef4L},tables={0xc2f0510L,0xc77adfcL},bases={0x1a87658L,0x8bd3e24L},branches={0x1a87668L,0x8bd3e20L};
  int[] counts={379,13},widths={4,1};
  String[] hashes={"6c6c6bd97491cf348583d4a7fe82511952ef59ad370fffeb0fde50d39ba63348","538a9623460044c18dfd44319b02c917ec8e99960e6d318f00ce89ba45033e6a"};
  String[] thashes={"0058d8abf08b3d6146ac39c07c74e3528a421fa7727d8d7597405b76d2109ec8","9d1bc66e126910e38f7cbc5f6aa60cb0ddb228346af2a495e5c28b1c475c731c"};
  ArrayList<String> results=new ArrayList<>();
  for(int i=0;i<2;i++) {
   if(!hash(entries[i],(int)(ends[i]-entries[i])).equals(hashes[i])||!hash(tables[i],counts[i]*widths[i]).equals(thashes[i]))throw new Exception("Proof bytes differ");
   Function f=getFunctionAt(toAddr(entries[i]));if(f==null)throw new Exception("Missing exact entry");
   AddressSet range=new AddressSet(toAddr(entries[i]),toAddr(ends[i]-1));
   ArrayList<Address> dests=new ArrayList<>();
   for(int j=0;j<counts[i];j++) {
    long dest=bases[i]+(widths[i]==4?(long)getInt(toAddr(tables[i]+4*j)):4L*(getByte(toAddr(tables[i]+j))&255));
    if(!range.contains(toAddr(dest))||(dest&3)!=0)throw new Exception("Destination outside proven range");
    dests.add(toAddr(dest));
    DisassembleCommand cmd=new DisassembleCommand(toAddr(dest),range,true);
    cmd.applyTo(currentProgram,monitor);if(getInstructionAt(toAddr(dest))==null)throw new Exception("Cannot decode destination");
   }
   int tails=0;
   if(i==1) {
    // Complete pinned leaf dispatch has no SP/LR mutation or BL. Each out-of-range
    // direct B preserves the caller's link register and original stack: a tail call.
    for(long a=entries[i];a<ends[i];a+=4) {
     int w=getInt(toAddr(a));if((w&0xfc000000)!=0x14000000)continue;
     int imm=w&0x3ffffff;if((imm&0x2000000)!=0)imm|=0xfc000000;
     long target=a+4L*imm;if(range.contains(toAddr(target)))continue;
     Instruction ins=getInstructionAt(toAddr(a));if(ins==null||ins.getFlowOverride()!=FlowOverride.NONE)throw new Exception("Tail branch mismatch");
     ins.setFlowOverride(FlowOverride.CALL_RETURN);tails++;
    }
    if(tails!=15)throw new Exception("Unexpected tail count");
   }
   Instruction ins=getInstructionAt(toAddr(branches[i]));
   if(ins==null||!ins.getFlowType().isComputed())throw new Exception("Missing computed branch");
   Namespace ov=HighFunction.findOverrideSpace(f);
   if(ov!=null&&HighFunction.findNamespace(currentProgram.getSymbolTable(),ov,"jmp_"+toAddr(branches[i]))!=null)throw new Exception("Existing override");
   for(Address dest:dests)ins.addOperandReference(0,dest,RefType.COMPUTED_JUMP,SourceType.USER_DEFINED);
   new JumpTable(toAddr(branches[i]),dests,true,0).writeOverride(f);
   AddressSetView body=CreateFunctionCmd.getFunctionBody(currentProgram,f.getEntryPoint(),false,monitor);
   if(body==null||body.isEmpty()||body.getNumAddresses()>1048576)throw new Exception("Invalid proposed body");
   Iterator<Function> it=currentProgram.getFunctionManager().getFunctionsOverlapping(body);
   while(it.hasNext())if(!it.next().equals(f))throw new Exception("Body overlaps another function");
   long old=f.getBody().getNumAddresses();f.setBody(body);
   results.add("{\"entry\":\""+f.getEntryPoint()+"\",\"old_bytes\":"+old+",\"new_bytes\":"+body.getNumAddresses()+",\"table_destinations\":"+dests.size()+",\"tail_calls\":"+tails+"}");
  }
  Files.writeString(out,"{\"binary_modified\":false,\"results\":["+String.join(",",results)+"],\"proof\":\"evidence/core-switch-proof-015.json\",\"project_save_pending\":true}\n",StandardOpenOption.CREATE_NEW);
 }
}
