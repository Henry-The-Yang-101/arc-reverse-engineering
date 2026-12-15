// Retry failed decompilation using documented analysis options, without patching code.
// Args: targets-file new-output-directory wall-seconds [per-attempt-seconds]
// @category ArcRecovery
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.PcodeOp;
import java.nio.file.*;
import java.io.*;
import java.util.*;

public class ArcOptionExport extends GhidraScript {
    private String clean(String value) {
        return value==null?"":value.replace('\n',' ').replace('\r',' ').replace('\t',' ');
    }
    public void run() throws Exception {
        String[] args=getScriptArgs();Path out=Paths.get(args[1]);
        if(Files.exists(out))throw new IOException("Refusing existing directory: "+out);
        Files.createDirectories(out);
        long deadline=System.currentTimeMillis()+Long.parseLong(args[2])*1000;
        int timeout=args.length>3?Integer.parseInt(args[3]):30;
        LinkedHashSet<String> targets=new LinkedHashSet<>();
        for(String line:Files.readAllLines(Paths.get(args[0]))) {
            if(!line.isBlank())targets.add(line.split("\t",2)[0]);
        }
        String[] modes={"no-predicate-large-payload", "no-pointer-inference-large-payload", "no-datatype-splitting-large-payload", "conservative-large-payload"};
        DecompInterface[] interfaces=new DecompInterface[modes.length];
        int attempted=0,successful=0,missing=0,attemptCalls=0,assemblyFiles=0,truncated=0,deferred=0;
        try {
            for(int i=0;i<modes.length;i++) {
                interfaces[i]=new DecompInterface();DecompileOptions options=new DecompileOptions();
                options.setIgnoreUnimplemented(false);options.setMaxPayloadMBytes(256);
                if(i==0)options.setPredicate(false);
                if(i==1)options.setInferConstantPointers(false);
                if(i==2){options.setSplitStructures(false);options.setSplitArrays(false);options.setSplitPointers(false);}
                if(i==3){options.setPredicate(false);options.setInferConstantPointers(false);options.setRespectReadOnly(false);options.setEliminateUnreachable(false);options.setSimplifyDoublePrecision(false);}
                interfaces[i].setOptions(options);
                if(!interfaces[i].openProgram(currentProgram))throw new IOException("Cannot open copied program");
            }
        try(PrintWriter index=new PrintWriter(out.resolve("index.tsv").toFile());
            PrintWriter attempts=new PrintWriter(out.resolve("attempts.tsv").toFile());
            PrintWriter assemblyIndex=new PrintWriter(out.resolve("assembly-index.tsv").toFile())) {
            index.println("address\tsize\tname\tstatus\tfile\terror");
            attempts.println("address\tmode\tseconds\tstatus\terror");
            assemblyIndex.println("address\tinstructions\ttruncated\tfile\tpcode_file\ttruncation_reason");
            for(String target:targets) {
                if(System.currentTimeMillis()>deadline||monitor.isCancelled())break;
                Function f=getFunctionAt(toAddr(target));attempted++;
                if(f==null){missing++;index.println(target+"\t0\t\tmissing\t\tNo function at exact entry");continue;}
                boolean ok=false;String error="";int modesAttempted=0;
                for(int i=0;i<modes.length;i++) {
                    if(System.currentTimeMillis()>deadline||monitor.isCancelled())break;
                    long start=System.currentTimeMillis();attemptCalls++;modesAttempted++;
                    DecompileResults result=interfaces[i].decompileFunction(f,timeout,monitor);
                    error=clean(result.getErrorMessage());
                    ok=result.decompileCompleted()&&result.getDecompiledFunction()!=null;
                    attempts.println(f.getEntryPoint()+"\t"+modes[i]+"\t"+((System.currentTimeMillis()-start)/1000.0)+"\t"+(ok?"ok":"failed")+"\t"+error);
                    attempts.flush();
                    if(ok) {
                        String file=f.getEntryPoint()+".c";
                        String header="/* Ghidra pseudocode, not original or buildable source.\n * Exact entry: "+f.getEntryPoint()+
                            "\n * Retry analysis mode: "+modes[i]+"\n * Alternative modes alter inference/optimization, not binary bytes.\n * Successful decompilation does not establish semantic fidelity. */\n\n";
                        Files.writeString(out.resolve(file),header+result.getDecompiledFunction().getC());
                        index.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\tok\t"+file+"\t");
                        successful++;break;
                    }
                }
                if(!ok) {
                    String status=modesAttempted==modes.length?"failed":"deferred";
                    if(status.equals("deferred")){deferred++;error="Budget/cancellation ended after "+modesAttempted+" of "+modes.length+" modes; last error: "+error;}
                    index.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getName()+"\t"+status+"\t\t"+error);
                    String name=f.getEntryPoint().toString();int instructions=0;
                    InstructionIterator iterator=currentProgram.getListing().getInstructions(f.getBody(),true);
                    try(PrintWriter asm=new PrintWriter(out.resolve(name+".asm").toFile());
                        PrintWriter pcode=new PrintWriter(out.resolve(name+".pcode.txt").toFile())) {
                        asm.println("# Current Ghidra function-body instruction listing; boundaries remain analysis estimates.");
                        pcode.println("# Raw instruction p-code, not decompiler output or original source.");
                        while(iterator.hasNext()&&instructions<50000&&System.currentTimeMillis()<deadline&&!monitor.isCancelled()) {
                            Instruction ins=iterator.next();instructions++;
                            asm.println(ins.getAddress()+"\t"+HexFormat.of().formatHex(ins.getBytes())+"\t"+ins);
                            pcode.println(ins.getAddress()+" "+ins);
                            try { for(PcodeOp op:ins.getPcode())pcode.println("  "+op); }
                            catch(Exception ex){pcode.println("  ERROR: "+clean(ex.toString()));}
                        }
                    }
                    boolean cut=iterator.hasNext();if(cut)truncated++;assemblyFiles++;
                    String reason=!cut?"":monitor.isCancelled()?"cancelled":System.currentTimeMillis()>=deadline?"wall-budget":"instruction-cap";
                    assemblyIndex.println(name+"\t"+instructions+"\t"+cut+"\t"+name+".asm\t"+name+".pcode.txt\t"+reason);
                }
                index.flush();println("Retried "+attempted+" entries; "+successful+" exported");
            }
        }
        }finally{for(DecompInterface dc:interfaces)if(dc!=null)dc.dispose();}
        String result="{\"eligible\":"+targets.size()+",\"attempted\":"+attempted+",\"decompiled\":"+successful+
            ",\"failed\":"+(attempted-successful-deferred)+",\"deferred\":"+deferred+",\"missing\":"+missing+",\"decompiler_calls\":"+attemptCalls+
            ",\"fallback_assembly_files\":"+assemblyFiles+",\"truncated_assembly_files\":"+truncated+",\"binary_modified\":false}";
        Files.writeString(out.resolve("summary.json"),result);println(result);
    }
}
