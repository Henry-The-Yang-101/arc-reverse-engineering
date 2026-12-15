// Verify the copied Mach-O's chained _abort import before annotating one stub.
// Args: workspace/working/ArcCore.arm64 new-evidence-json
// No bytes, signatures, caller bodies, or decompiler implementation are changed.
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import java.nio.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

public class ArcCoreAbort extends GhidraScript {
    private static final long STUB=0x0c0a7298L, POINTER=0x0d3b4258L;
    private static final int[] WORDS={0xb0009870,0xf9412e10,0xd61f0200};
    private long mappedOffset(ByteBuffer b,long address) throws Exception {
        int count=b.getInt(16),pos=32;
        if(count<1||count>10000)throw new IllegalStateException("Invalid command count");
        for(int i=0;i<count;i++) {
            int command=b.getInt(pos),size=b.getInt(pos+4);
            if(size<8||pos+size>b.capacity())throw new IllegalStateException("Invalid command bounds");
            if(command==0x19) {
                long vm=b.getLong(pos+24),offset=b.getLong(pos+40),length=b.getLong(pos+48);
                if(address>=vm&&address<vm+length)return offset+address-vm;
            }
            pos+=size;
        }
        throw new IllegalStateException("Unmapped proof address");
    }
    private String quote(String text) {
        return "\""+text.replace("\\","\\\\").replace("\"","\\\"")+"\"";
    }
    public void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2)throw new IllegalArgumentException("Expected copied binary and new evidence path");
        Path binary=Paths.get(args[0]).toAbsolutePath().normalize();
        Path out=Paths.get(args[1]).toAbsolutePath().normalize();
        if(!binary.getFileName().toString().equals("ArcCore.arm64")||
           !binary.getParent().getFileName().toString().equals("working"))
            throw new IllegalStateException("Only the workspace working/ArcCore.arm64 copy is accepted");
        Path root=binary.getParent().getParent();
        if(!out.startsWith(root)||out.startsWith(root.resolve("snapshots"))||Files.exists(out))
            throw new IllegalStateException("Evidence must be a new workspace file outside snapshots");
        if(!currentProgram.getName().equals("ArcCore.arm64"))throw new IllegalStateException("Wrong program");
        byte[] bytes=Files.readAllBytes(binary);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        if(!sha.equals("2c9d6b7734e18f67212f13fd82de8b13fef2373c61ac47178453c84f4077fec2"))
            throw new IllegalStateException("Copied binary differs from independently verified snapshot");
        String programSha=currentProgram.getExecutableSHA256();
        if(programSha==null||!programSha.equalsIgnoreCase(sha))
            throw new IllegalStateException("Program import hash differs from copied binary");
        ByteBuffer b=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        if(b.getInt(0)!=0xfeedfacf||b.getInt(4)!=0x100000c)throw new IllegalStateException("Not ARM64 Mach-O");
        int diskStub=Math.toIntExact(mappedOffset(b,STUB));
        for(int i=0;i<WORDS.length;i++) {
            if(b.getInt(diskStub+i*4)!=WORDS[i]||getInt(toAddr(STUB+i*4))!=WORDS[i])
                throw new IllegalStateException("Stub bytes differ from independently verified build");
        }
        // ADRP x16, 0xd3b4000; LDR x16,[x16,#0x258]; BR x16.
        long raw=b.getLong(Math.toIntExact(mappedOffset(b,POINTER)));
        if(raw!=0x8010000000000050L)throw new IllegalStateException("Unexpected chained binding word");
        int ordinal=(int)(raw&0xffffff),pos=32,fixups=-1;
        for(int i=0;i<b.getInt(16);i++) {
            if(b.getInt(pos)==0x80000034)fixups=b.getInt(pos+8);
            pos+=b.getInt(pos+4);
        }
        if(fixups<0)throw new IllegalStateException("Missing chained fixups");
        int imports=b.getInt(fixups+8),symbols=b.getInt(fixups+12),count=b.getInt(fixups+16);
        if(b.getInt(fixups+20)!=1||b.getInt(fixups+24)!=0||ordinal>=count)
            throw new IllegalStateException("Unsupported chained import format");
        int imp=b.getInt(fixups+imports+ordinal*4),nameOffset=fixups+symbols+(imp>>>9),end=nameOffset;
        while(end<bytes.length&&bytes[end]!=0&&end-nameOffset<4096)end++;
        if(end==bytes.length||end-nameOffset>=4096)throw new IllegalStateException("Invalid symbol name");
        String name=new String(bytes,nameOffset,end-nameOffset,StandardCharsets.UTF_8);
        if(!name.equals("_abort"))throw new IllegalStateException("Binding is not _abort: "+name);
        Function function=getFunctionAt(toAddr(STUB));
        if(function==null)throw new IllegalStateException("Verified stub lacks an existing exact function entry");
        boolean before=function.hasNoReturn();
        function.setNoReturn(true);
        if(!function.hasNoReturn())throw new IllegalStateException("No-return annotation did not persist in transaction");
        String evidence="{\"stub\":\"0c0a7298\",\"pointer\":\"0d3b4258\",\"chained_word\":\"8010000000000050\","+
            "\"import_ordinal\":80,\"import_symbol\":\"_abort\",\"binary\":"+quote(binary.toString())+","+
            "\"binary_sha256\":"+quote(sha)+",\"program_stub_bytes_match\":true,"+
            "\"no_return_before\":"+before+",\"no_return_after\":true,\"binary_modified\":false,"+
            "\"scope\":\"Only the verified abort stub no-return model was annotated; recovery hypothesis remains unconfirmed until callers are re-exported.\"}";
        Files.writeString(out,evidence+"\n",StandardOpenOption.CREATE_NEW);
        println(evidence);
    }
}
