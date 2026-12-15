// Model two verified restored-frame/direct-entry tail transfers as calls that return to the original caller.
// Args: NEW evidence JSON. Pinned exact function bytes; only flow annotations change.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
public class ArcCoreTailReturns extends GhidraScript {
 public void run() throws Exception {
  if(!currentProgram.getExecutableSHA256().equalsIgnoreCase("2c9d6b7734e18f67212f13fd82de8b13fef2373c61ac47178453c84f4077fec2"))throw new Exception("Wrong binary");
  Path out=Paths.get(getScriptArgs()[0]);if(Files.exists(out))throw new Exception("Existing evidence");
  long[] entries={0x138d5c0L,0x8bafef8L},branches={0x138d860L,0x8baff3cL},targets={0x41bde48L,0x8bd3decL};int[] sizes={680,76};
  String[] hashes={"537a552bddee7d0fd9dd3ae6a18ff37c9af99f0cae229c677142933207d9cf40","a686df028290802b9f4d6b532802835d48afbc0f4d8ca4013bab543182e7df43"};
  Instruction[] instructions=new Instruction[2];
  for(int i=0;i<2;i++) {
   Function f=getFunctionAt(toAddr(entries[i]));Function target=getFunctionAt(toAddr(targets[i]));
   if(f==null||target==null||f.getBody().contains(toAddr(targets[i]))||!f.getBody().contains(toAddr(branches[i])))throw new Exception("Ownership mismatch");
   byte[] bytes=new byte[sizes[i]];currentProgram.getMemory().getBytes(toAddr(entries[i]),bytes);
   if(!HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)).equals(hashes[i]))throw new Exception("Bytes mismatch");
   Instruction ins=getInstructionAt(toAddr(branches[i]));int word=getInt(ins.getAddress());int imm=word&0x3ffffff;if((imm&0x2000000)!=0)imm|=0xfc000000;
   if((word&0xfc000000)!=0x14000000||branches[i]+4L*imm!=targets[i]||ins.getFlowOverride()!=FlowOverride.NONE)throw new Exception("Not original direct B");
   instructions[i]=ins;
  }
  // First function: SUB SP,#0xf0; saves LR/FP and callee-saved registers, then restores
  // all of them and ADD SP,#0xf0 immediately before B. Second: no SP/LR write or call
  // on either transfer path, verified by the complete pinned 76-byte body.
  for(Instruction ins:instructions)ins.setFlowOverride(FlowOverride.CALL_RETURN);
  Files.writeString(out,"{\"binary_modified\":false,\"flow_overrides\":2,\"branches\":[\"138d860\",\"8baff3c\"],\"destinations\":[\"41bde48\",\"8bd3dec\"],\"proof\":\"evidence/core-tail-proof-010.json\",\"basis\":\"Direct B to separate existing metadata-backed functions after frame restoration or with unchanged SP/LR; signatures remain unknown.\",\"project_save_pending\":true}\n",StandardOpenOption.CREATE_NEW);
 }
}
