// Read-only validation of persisted ArcCore instruction prototypes after USDOT repair.
// Args: ArcCore-usdot-sites.tsv new-output-directory [export]
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.nio.file.*;
import java.io.*;
import java.util.*;

public class ArcValidateUsdot extends GhidraScript {
    private void require(boolean condition,String message) {
        if(!condition)throw new IllegalStateException(message);
    }
    private boolean register(Varnode value,long offset,int size) {
        return value!=null&&value.isRegister()&&value.getOffset()==offset&&value.getSize()==size;
    }
    private String clean(String value) {
        return value==null?"":value.replace('\t',' ').replace('\n',' ').replace('\r',' ');
    }
    private int check(Instruction instruction,int word,PrintWriter detail) throws Exception {
        require(instruction.getMnemonicString().equals("usdot"),"Wrong mnemonic: "+instruction);
        require(instruction.getLength()==4,"Wrong instruction length");
        int q=(word>>>30)&1,d=word&31,n=(word>>>5)&31,m=(word>>>16)&31;
        int lane=((word>>>11)&1)*2+((word>>>21)&1),size=q==0?8:16;
        PcodeOp[] ops=instruction.getPcode();
        require(ops!=null&&ops.length>0,"No p-code");
        PcodeOp dot=null;Set<Long> zeroWrites=new HashSet<>();
        detail.println(instruction.getAddress()+" "+instruction);
        for(PcodeOp op:ops){
            detail.println(op);
            require(op.getOpcode()!=PcodeOp.UNIMPLEMENTED,"UNIMPLEMENTED p-code");
            if(op.getOutput()!=null)require(op.getOutput().getAddress().getAddressSpace()!=null,"Null output space");
            for(Varnode input:op.getInputs())require(input!=null&&input.getAddress().getAddressSpace()!=null,"Null input space");
            if(op.getOpcode()==PcodeOp.CALLOTHER){
                String name=currentProgram.getLanguage().getUserDefinedOpName((int)op.getInput(0).getOffset());
                require(name.equals("NEON_usdot"),"Unexpected userop "+name);
                require(dot==null,"Multiple dot operations");dot=op;
            }
            if(op.getOpcode()==PcodeOp.COPY&&op.getNumInputs()==1&&op.getInput(0).isConstant()&&op.getInput(0).getOffset()==0&&op.getOutput().isRegister()){
                require(op.getOutput().getSize()==8,"Unexpected zero width");zeroWrites.add(op.getOutput().getOffset());
            }
        }
        require(dot!=null&&dot.getNumInputs()==4,"Expected accumulator plus two inputs");
        require(register(dot.getOutput(),0x5000+32*d,size),"Wrong destination");
        require(register(dot.getInput(1),0x5000+32*d,size),"Wrong accumulator");
        require(register(dot.getInput(2),0x5000+32*n,size),"Wrong unsigned source");
        require(register(dot.getInput(3),0x5000+32*m+4*lane,4),"Wrong signed 4-byte lane");
        Set<Long> expectedZeros=new HashSet<>();for(int off=size;off<32;off+=8)expectedZeros.add(0x5000L+32*d+off);
        require(zeroWrites.equals(expectedZeros),"Wrong upper-register clearing");
        detail.println();return ops.length;
    }
    public void run() throws Exception {
        require(currentProgram!=null&&currentProgram.getName().equals("ArcCore.arm64"),"Expected copied ArcCore program");
        require(currentProgram.getLanguageID().toString().equals("AARCH64:LE:64:AppleSilicon"),"Expected AppleSilicon language");
        String[] args=getScriptArgs();require(args.length>=2,"Expected sites TSV and new output directory");
        Path output=Paths.get(args[1]);require(!Files.exists(output),"Refusing existing output directory");Files.createDirectories(output);
        int candidates=0,defined=0,passed=0,undefined=0,failed=0,exported=0;
        try(PrintWriter index=new PrintWriter(output.resolve("index.tsv").toFile());
            PrintWriter detail=new PrintWriter(output.resolve("pcode.txt").toFile());
            PrintWriter missing=new PrintWriter(output.resolve("undefined-sites.tsv").toFile())){
            index.println("address\tstatus\tactual_containing_function\tinstruction\tpcode_operations\terror");
            missing.println("address\tword\tpreceding_metadata_not_owner");
            for(String line:Files.readAllLines(Paths.get(args[0]))){
                if(line.isBlank()||line.startsWith("address\t"))continue;
                String[] row=line.split("\t");Address address=toAddr(row[0]);int expected=(int)Long.parseUnsignedLong(row[1],16);candidates++;
                Instruction instruction=getInstructionAt(address);
                if(instruction==null){undefined++;missing.println(row[0]+"\t"+row[1]+"\t"+row[2]);index.println(address+"\tundefined\t\t\t\t");continue;}
                defined++;Function function=getFunctionContaining(address);String owner=function==null?"":function.getEntryPoint().toString();
                try{
                    byte[] bytes=new byte[4];require(currentProgram.getMemory().getBytes(address,bytes)==4,"Short program read");
                    int actual=(bytes[0]&255)|((bytes[1]&255)<<8)|((bytes[2]&255)<<16)|((bytes[3]&255)<<24);
                    require(actual==expected,"Program bytes differ from copied binary scan");
                    require((actual&0xbfc0f400)==0x0f80f000,"Not USDOT by element");
                    int count=check(instruction,actual,detail);passed++;
                    index.println(address+"\tok\t"+owner+"\t"+instruction+"\t"+count+"\t");
                }catch(Exception ex){failed++;index.println(address+"\tfailed\t"+owner+"\t"+clean(instruction.toString())+"\t\t"+clean(ex.toString()));}
            }
        }
        if(args.length>2&&args[2].equals("export")&&failed==0){
            DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
            try(PrintWriter index=new PrintWriter(output.resolve("exports.tsv").toFile())){
                index.println("address\tstatus\tfile");
                for(long entry:new long[]{0x50053d0L,0x50a7634L}){
                    Function f=getFunctionAt(toAddr(entry));
                    if(f==null){index.println(Long.toHexString(entry)+"\tundefined\t");continue;}
                    DecompileResults result=dc.decompileFunction(f,15,monitor);
                    if(result.decompileCompleted()&&result.getDecompiledFunction()!=null){
                        String name=Long.toHexString(entry)+".c";
                        Files.writeString(output.resolve(name),"/* Existing ArcCore function, re-exported after USDOT prototype validation.\n * Opaque SIMD intrinsics and incomplete analysis remain. No redisassembly performed. */\n"+result.getDecompiledFunction().getC());
                        index.println(Long.toHexString(entry)+"\tok\t"+name);exported++;
                    }else index.println(Long.toHexString(entry)+"\tfailed\t");
                }
            }finally{dc.dispose();}
        }
        Files.writeString(output.resolve("summary.json"),"{\"candidate_sites\":"+candidates+",\"already_defined_sites\":"+defined+
            ",\"passed\":"+passed+",\"undefined\":"+undefined+",\"failed\":"+failed+",\"functions_exported\":"+exported+
            ",\"all_defined_sites_pass\":"+(defined>0&&failed==0)+",\"redisassembly_performed\":false,\"program_modified\":false}\n");
        require(defined>0&&failed==0,"Persisted USDOT validation failed or found no defined sites; inspect saved summary");
        println("USDOT persisted prototypes: "+passed+" passed; "+undefined+" sites remain undefined");
    }
}
