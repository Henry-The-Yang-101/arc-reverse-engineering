// Repair the metadata-backed SwiftSoup parser switch and its independently bounded adjacent table.
// Args: pinned thin binary, NEW evidence JSON. Never writes executable bytes or function signatures.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import java.nio.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
public class ArcMainParserSwitch extends GhidraScript {
 final long ENTRY=0x101af2740L,END=0x101b0a8dcL,IMAGE=0x100000000L;
 int word(ByteBuffer b,long a){return b.getInt(Math.toIntExact(a-IMAGE));}
 void words(ByteBuffer b,long start,int[] expected)throws Exception{for(int i=0;i<expected.length;i++)if(word(b,start+i*4)!=expected[i]||getInt(toAddr(start+i*4))!=expected[i])throw new Exception("Proof mismatch "+Long.toHexString(start+i*4));}
 public void run() throws Exception {
  String[] a=getScriptArgs();Path out=Paths.get(a[1]);if(Files.exists(out))throw new Exception("Existing evidence");
  byte[] bytes=Files.readAllBytes(Paths.get(a[0]));String hash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
  if(!hash.equals("7ccae304d77df9e9a06cc3b8f9a9aaa78b5f3cd2be52145f4f520c265fdf742d")||!hash.equalsIgnoreCase(currentProgram.getExecutableSHA256()))throw new Exception("Wrong binary");
  ByteBuffer b=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
  words(b,0x101af2778L,new int[]{0x92401c48,0xaa1503f8,0xaa0103f9,0xaa0003fc,0x900000c9,0x91237129,0x1000000a,0xb8a8792b,0x8b0b014a,0xd61f0140});
  words(b,0x101af5cd8L,new int[]{0x39434100,0x51000408,0x7101411f,0x5403df28,0xb00000a9,0x9124e129,0x1000000a,0xb8a8792b,0x8b0b014a,0xd61f0140});
  // Exact enum descriptor: 23 empty cases, zero payload cases. Field names and descriptor binding
  // independently decoded in evidence/main-switch-proof-008.json.
  words(b,0x103cda428L,new int[]{0x00000052,0xffffd100,0xffa7d8c0,0xfde3ccc0,0x00135660,0x00000000,0x00000017});
  long[] branches={0x101af279cL,0x101af5cfcL},tables={0x101b0a8dcL,0x101b0a938L},bases={0x101af2790L,0x101af5cf0L};int[] counts={23,81};
  if(tables[0]+counts[0]*4!=tables[1]||tables[1]+counts[1]*4!=0x101b0aa7cL)throw new Exception("Table boundaries");
  Function f=getFunctionAt(toAddr(ENTRY));if(f==null)throw new Exception("No root function");
  ArrayList<ArrayList<Address>> dests=new ArrayList<>();
  for(int i=0;i<2;i++) {
   Namespace ns=HighFunction.findOverrideSpace(f);if(ns!=null&&HighFunction.findNamespace(currentProgram.getSymbolTable(),ns,"jmp_"+toAddr(branches[i]))!=null)throw new Exception("Existing override");
   LinkedHashSet<Address> unique=new LinkedHashSet<>();
   for(int j=0;j<counts[i];j++) {
    long slot=tables[i]+j*4;int v=word(b,slot);if(getInt(toAddr(slot))!=v)throw new Exception("Table changed");long target=bases[i]+v;
    if(target<ENTRY||target>=END||(target&3)!=0)throw new Exception("Target outside parser body");
    words(b,target,new int[]{word(b,target)});Function owner=getFunctionContaining(toAddr(target));if(owner!=null&&owner!=f)throw new Exception("Other target owner: "+owner.getEntryPoint());unique.add(toAddr(target));
   }
   dests.add(new ArrayList<>(unique));
  }
  AddressSet bound=new AddressSet(toAddr(ENTRY),toAddr(END-1));int tx=currentProgram.startTransaction("Verified parser tables");boolean commit=false;
  try {
   for(var list:dests)for(Address target:list) {
    if(getInstructionAt(target)==null) {DisassembleCommand cmd=new DisassembleCommand(target,bound,true);cmd.applyTo(currentProgram,monitor);}
    if(getInstructionAt(target)==null)throw new Exception("Undefined verified destination "+target);
   }
   AddressSet preliminary=new AddressSet(f.getBody());
   for(long branch:branches)preliminary.addRange(toAddr(branch),toAddr(branch+3));
   for(var it=currentProgram.getFunctionManager().getFunctionsOverlapping(preliminary);it.hasNext();)if(!it.next().getEntryPoint().equals(f.getEntryPoint()))throw new Exception("Dispatch ownership conflict");
   f.setBody(preliminary);
   for(int i=0;i<2;i++) {
    Instruction ins=getInstructionAt(toAddr(branches[i]));if(ins==null||!ins.getFlowType().isComputed()||!ins.getFlowType().isJump())throw new Exception("Undefined dispatch");
    for(Reference ref:ins.getReferencesFrom())if(ref.getReferenceType().isJump()&&!dests.get(i).contains(ref.getToAddress()))throw new Exception("Unexplained jump reference");
    for(Address target:dests.get(i))ins.addOperandReference(0,target,RefType.COMPUTED_JUMP,SourceType.USER_DEFINED);
    new JumpTable(toAddr(branches[i]),dests.get(i),true,0).writeOverride(f);
   }
   AddressSetView proposed=CreateFunctionCmd.getFunctionBody(currentProgram,toAddr(ENTRY),false,monitor);
   if(proposed==null||!bound.contains(proposed))throw new Exception("Proposed body exceeds verified parser span");
   for(var it=currentProgram.getFunctionManager().getFunctionsOverlapping(proposed);it.hasNext();)if(!it.next().getEntryPoint().equals(f.getEntryPoint()))throw new Exception("Body overlaps another function");
   long old=f.getBody().getNumAddresses();CreateFunctionCmd.fixupFunctionBody(currentProgram,f,monitor);
   String evidence="{\"binary_sha256\":\""+hash+"\",\"binary_modified\":false,\"old_body_bytes\":"+old+",\"new_body_bytes\":"+f.getBody().getNumAddresses()+",\"primary_entries\":23,\"secondary_entries\":81,\"primary_unique_destinations\":"+dests.get(0).size()+",\"secondary_unique_destinations\":"+dests.get(1).size()+",\"semantic_domain\":\"Valid SwiftSoup.HtmlTreeBuilderState tags, supported by 23-case metadata and table adjacency; malformed out-of-range enum values are not modeled.\",\"proof\":\"evidence/main-switch-proof-008.json\",\"project_save_pending\":true}";
   Files.writeString(out,evidence+"\n",StandardOpenOption.CREATE_NEW);commit=true;println(evidence);
  }finally{currentProgram.endTransaction(tx,commit);}
 }
}
