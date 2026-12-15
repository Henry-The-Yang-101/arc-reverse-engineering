// Exact full-frame restorations followed by direct branches in the large engine dispatcher.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
public class ArcCoreLargeTails extends GhidraScript {
 public void run()throws Exception {
  Path out=Paths.get(getScriptArgs()[0]);if(Files.exists(out))throw new Exception("Existing evidence");
  if(!currentProgram.getExecutableSHA256().equalsIgnoreCase("2c9d6b7734e18f67212f13fd82de8b13fef2373c61ac47178453c84f4077fec2"))throw new Exception("Wrong binary");
  long lo=0x1a87600L,hi=0x1ad0adcL;byte[] body=new byte[(int)(hi-lo)];currentProgram.getMemory().getBytes(toAddr(lo),body);
  if(!HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(body)).equals("6c6c6bd97491cf348583d4a7fe82511952ef59ad370fffeb0fde50d39ba63348"))throw new Exception("Body proof mismatch");
  int[] restore={0x910ec3ff,0xa9457bfd,0xa9444ff4,0xa94357f6,0xa9425ff8,0xa94167fa,0xa8c66ffc};
  Function f=getFunctionAt(toAddr(lo));ArrayList<Instruction> edits=new ArrayList<>();ArrayList<String> proof=new ArrayList<>();
  for(long a=lo+28;a<hi;a+=4) {
   int w=getInt(toAddr(a));if((w&0xfc000000)!=0x14000000)continue;
   boolean match=true;for(int j=0;j<7;j++)if(getInt(toAddr(a-28+j*4))!=restore[j])match=false;
   if(!match)continue;
   int imm=w&0x3ffffff;if((imm&0x2000000)!=0)imm|=0xfc000000;long target=a+4L*imm;
   if(target>=lo&&target<hi)throw new Exception("Restored-frame branch remains inside dispatcher");
   Instruction ins=getInstructionAt(toAddr(a));
   if(ins==null||!f.getBody().contains(toAddr(a))||ins.getFlowOverride()!=FlowOverride.NONE)throw new Exception("Tail instruction/ownership mismatch");
   edits.add(ins);proof.add("{\"branch\":\""+Long.toHexString(a)+"\",\"target\":\""+Long.toHexString(target)+"\"}");
  }
  if(edits.size()!=61)throw new Exception("Unexpected verified epilogue count: "+edits.size());
  for(Instruction ins:edits)ins.setFlowOverride(FlowOverride.CALL_RETURN);
  Files.writeString(out,"{\"binary_modified\":false,\"restored_frame_bytes\":1040,\"tail_calls\":["+String.join(",",proof)+"],\"basis\":\"Pinned ADD SP 0x3b0, restore LR/FP and all callee-saved GPRs, postincrement SP 0x60, then direct B outside dispatcher. Unknown target signatures remain unknown.\",\"project_save_pending\":true}\n",StandardOpenOption.CREATE_NEW);
 }
}
