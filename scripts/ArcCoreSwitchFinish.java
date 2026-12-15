// Guarded destination-only switch overrides for two ArcCore backward-normalization failures.
// Args: workspace/working/ArcCore.arm64 new-evidence-json
// Uses the supported JumpTable API shown by bundled SwitchOverride.java.
// No bytes, function starts, source signatures, or numeric case labels are invented.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import java.nio.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

public class ArcCoreSwitchFinish extends GhidraScript {
    private static final String SHA="2c9d6b7734e18f67212f13fd82de8b13fef2373c61ac47178453c84f4077fec2";
    private static final long[] ENTRIES={0x0243b2ccL,0x08440db4L};
    private static final long[] BRANCHES={0x0243b2ecL,0x08440de0L};
    private static final long[] TABLES={0x0db10c08L,0x0db10b78L};
    private static final long[] DEFAULTS={0x0843af24L,0x08438b78L};
    private static final long[][] DESTS={
        {0x0843b15cL,0x0843b3e8L,0x0243b2fcL,0x0843b620L,0x0843b8acL,
         0x0843b15cL,0x0243b2fcL,0x0843b620L,0x0843b8acL},
        {0x08438fe4L,0x08439450L,0x084398c8L,0x08439d34L,0x0843a1a0L,
         0x08438fe4L,0x084398c8L,0x08439d34L,0x0843a1a0L}};
    private static final int[][] DISPATCH={
        {0xb9404008,0x51001d08,0x7100211f,0x540000c8,0xb005b6a9,0x91302129,
         0xf8685925,0xb9408800,0xd61f00a0,0xf002ffe5,0x913c90a5,0x17fffffc},
        {0xb9403c08,0x51001d08,0x7100211f,0x54000089,0x10fbeda5,0xd503201f,
         0x14000004,0x9002b689,0x912de129,0xf8685925,0xb9403000,0xd61f00a0}};
    // One row for the default followed by each unique table destination, in order.
    private static final int[][][] TARGET_WORDS={
        {{0x71000488,0x54000124,0x529a7e69,0x4e020d20},
         {0x71000488,0x54000144,0x6f0387e0,0x529a7e69},
         {0x71000488,0x54000124,0x529a7e69,0x4e020d20},
         {0x71000488,0x540008a4,0x6f0387e0,0x529a7e69},
         {0x71000488,0x54000144,0x6f0387e0,0x529a7e69},
         {0x71000488,0x54000144,0x6f0387e0,0x529a7e69}},
        {{0xd10583ff,0x6d0d33ed,0x6d0e2beb,0x6d0f23e9},
         {0xd105c3ff,0x6d0e33ed,0x6d0f2beb,0x6d1023e9},
         {0xd10583ff,0x6d0d33ed,0x6d0e2beb,0x6d0f23e9},
         {0xd105c3ff,0x6d0e33ed,0x6d0f2beb,0x6d1023e9},
         {0xd105c3ff,0x6d0e33ed,0x6d0f2beb,0x6d1023e9},
         {0xd105c3ff,0x6d0e33ed,0x6d0f2beb,0x6d1023e9}}};
    private String q(String s) { return "\""+s.replace("\\","\\\\").replace("\"","\\\"")+"\""; }
    private long offset(ByteBuffer b,long address) {
        int pos=32;
        for(int i=0;i<b.getInt(16);i++) {
            int size=b.getInt(pos+4);
            if(size<8||pos+size>b.capacity())throw new IllegalStateException("Invalid load command");
            if(b.getInt(pos)==0x19) {
                long vm=b.getLong(pos+24),file=b.getLong(pos+40),len=b.getLong(pos+48);
                if(address>=vm&&address<vm+len)return file+address-vm;
            }
            pos+=size;
        }
        throw new IllegalStateException("Unmapped proof address "+Long.toHexString(address));
    }
    private void checkWords(ByteBuffer b,long start,int[] expected) throws Exception {
        for(int j=0;j<expected.length;j++) {
            long a=start+j*4;
            if(b.getInt(Math.toIntExact(offset(b,a)))!=expected[j]||getInt(toAddr(a))!=expected[j])
                throw new IllegalStateException("Instruction proof mismatch at "+Long.toHexString(a));
        }
    }
    public void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2)throw new IllegalArgumentException("Expected copied binary and NEW evidence JSON path");
        Path binary=Paths.get(args[0]).toRealPath();
        Path out=Paths.get(args[1]).toAbsolutePath().normalize();
        if(!binary.getFileName().toString().equals("ArcCore.arm64")||
           !binary.getParent().getFileName().toString().equals("working"))
            throw new IllegalStateException("Only working/ArcCore.arm64 is accepted");
        Path root=binary.getParent().getParent();
        Path parent=out.getParent().toRealPath();
        if(!parent.startsWith(root)||parent.startsWith(root.resolve("snapshots"))||Files.exists(out))
            throw new IllegalStateException("Evidence must be new and inside this workspace, outside snapshots");
        if(!currentProgram.getName().equals("ArcCore.arm64"))throw new IllegalStateException("Wrong program");
        byte[] bytes=Files.readAllBytes(binary);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        if(!sha.equals(SHA)||!sha.equalsIgnoreCase(currentProgram.getExecutableSHA256()))
            throw new IllegalStateException("Binary or imported-program SHA256 mismatch");
        ByteBuffer b=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        if(b.getInt(0)!=0xfeedfacf||b.getInt(4)!=0x100000c)throw new IllegalStateException("Not ARM64 Mach-O");
        Function[] functions=new Function[2];
        Instruction[] branches=new Instruction[2];
        ArrayList<ArrayList<Address>> destinations=new ArrayList<>();
        ArrayList<String> proofs=new ArrayList<>();
        for(int i=0;i<2;i++) {
            functions[i]=getFunctionAt(toAddr(ENTRIES[i]));
            if(functions[i]==null||!functions[i].getBody().contains(toAddr(BRANCHES[i])))
                throw new IllegalStateException("Expected existing function/body missing at "+Long.toHexString(ENTRIES[i]));
            checkWords(b,ENTRIES[i],DISPATCH[i]);
            branches[i]=getInstructionAt(toAddr(BRANCHES[i]));
            if(branches[i]==null||!branches[i].getFlowType().isJump()||!branches[i].getFlowType().isComputed())
                throw new IllegalStateException("Expected computed branch is not defined");
            Namespace ov=HighFunction.findOverrideSpace(functions[i]);
            if(ov!=null&&HighFunction.findNamespace(currentProgram.getSymbolTable(),ov,"jmp_"+toAddr(BRANCHES[i]))!=null)
                throw new IllegalStateException("Refusing to overwrite an existing switch override");
            int rawProgramWords=0,relocatedProgramWords=0;
            for(int j=0;j<9;j++) {
                long a=TABLES[i]+j*8,raw=0x0010000000000000L|DESTS[i][j];
                if(b.getLong(Math.toIntExact(offset(b,a)))!=raw)
                    throw new IllegalStateException("Original chained table proof mismatch");
                long programWord=getLong(toAddr(a));
                if(programWord==raw)rawProgramWords++;
                else if(programWord==DESTS[i][j])relocatedProgramWords++;
                else throw new IllegalStateException("Program table word differs from raw or exactly relocated proof");
            }
            LinkedHashSet<Long> unique=new LinkedHashSet<>();unique.add(DEFAULTS[i]);
            for(long dest:DESTS[i])unique.add(dest);
            ArrayList<Address> list=new ArrayList<>();ArrayList<String> owners=new ArrayList<>();int j=0;
            for(long dest:unique) {
                checkWords(b,dest,TARGET_WORDS[i][j++]);
                Instruction ins=getInstructionAt(toAddr(dest));
                if(ins==null) {
                    // The table pointer and first four words were checked against the pinned binary.
                    // Decode bounded flow only; never clear existing data or create function entries.
                    Address start=toAddr(dest);
                    DisassembleCommand cmd=new DisassembleCommand(start,new AddressSet(start,start.add(4095)),true);
                    if(!cmd.applyTo(currentProgram,monitor)||getInstructionAt(start)==null)
                        throw new IllegalStateException("Verified destination could not be decoded: "+start);
                    ins=getInstructionAt(start);
                }
                Function owner=getFunctionContaining(toAddr(dest));
                owners.add("{\"address\":"+q(Long.toHexString(dest))+",\"owner_before\":"+
                    (owner==null?"null":q(owner.getEntryPoint().toString()))+"}");
                list.add(toAddr(dest));
            }
            for(Reference ref:branches[i].getReferencesFrom()) {
                if(ref.getReferenceType().isJump()&&!list.contains(ref.getToAddress()))
                    throw new IllegalStateException("Unexpected pre-existing jump destination "+ref.getToAddress());
            }
            destinations.add(list);
            proofs.add("{\"function\":"+q(Long.toHexString(ENTRIES[i]))+",\"branch\":"+q(Long.toHexString(BRANCHES[i]))+
                ",\"table\":"+q(Long.toHexString(TABLES[i]))+",\"raw_program_table_words\":"+rawProgramWords+
                ",\"relocated_program_table_words\":"+relocatedProgramWords+",\"destinations\":["+String.join(",",owners)+"]}");
        }
        int transaction=currentProgram.startTransaction("Verified ArcCore switch destination overrides");
        boolean commit=false;ArrayList<String> outcomes=new ArrayList<>();
        try {
            for(int i=0;i<2;i++) {
                monitor.checkCancelled();
                for(Address a:destinations.get(i))
                    branches[i].addOperandReference(0,a,RefType.COMPUTED_JUMP,SourceType.USER_DEFINED);
                new JumpTable(toAddr(BRANCHES[i]),destinations.get(i),true,0).writeOverride(functions[i]);
                long oldSize=functions[i].getBody().getNumAddresses();
                AddressSetView proposed=CreateFunctionCmd.getFunctionBody(currentProgram,toAddr(ENTRIES[i]),false,monitor);
                ArrayList<String> overlaps=new ArrayList<>();
                if(proposed!=null) {
                    Iterator<Function> it=currentProgram.getFunctionManager().getFunctionsOverlapping(proposed);
                    while(it.hasNext()) {Function f=it.next();if(!f.getEntryPoint().equals(toAddr(ENTRIES[i])))overlaps.add(q(f.getEntryPoint().toString()));}
                }
                // Bundled fixup can shrink other functions. Refuse that side effect: retain the body if overlaps exist.
                boolean fixup=false;
                if(proposed!=null&&!proposed.isEmpty()&&proposed.getNumAddresses()<=1048576&&overlaps.isEmpty())
                    fixup=CreateFunctionCmd.fixupFunctionBody(currentProgram,functions[i],monitor);
                if(!functions[i].getBody().contains(toAddr(BRANCHES[i])))throw new IllegalStateException("Body lost guarded branch");
                outcomes.add("{\"function\":"+q(Long.toHexString(ENTRIES[i]))+",\"old_body_bytes\":"+oldSize+
                    ",\"new_body_bytes\":"+functions[i].getBody().getNumAddresses()+",\"body_fixup_changed\":"+fixup+
                    ",\"proposed_body_bytes\":"+(proposed==null?"null":proposed.getNumAddresses())+
                    ",\"overlapping_function_entries\":["+String.join(",",overlaps)+"]}");
            }
            String result="{\"binary_sha256\":"+q(sha)+",\"binary_modified\":false,\"overrides_written\":2,"+
                "\"numeric_case_labels_asserted\":false,\"project_save_pending\":true,\"proofs\":["+String.join(",",proofs)+
                "],\"outcomes\":["+String.join(",",outcomes)+"],\"scope\":\"Destination overrides and verified computed-jump references only; body fixup skipped if it would overlap other functions or exceed 1 MiB. Re-export and semantic validation remain pending.\"}";
            Files.writeString(out,result+"\n",StandardOpenOption.CREATE_NEW);commit=true;println(result);
        } finally {currentProgram.endTransaction(transaction,commit);}
    }
}
