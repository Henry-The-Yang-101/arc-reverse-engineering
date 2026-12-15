// Parse bundled JavaScript as data. Never import or execute the recovered bundle.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {parsers} from '../tools/js/node_modules/prettier/plugins/babel.mjs';
const root=path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const source=fs.readFileSync(path.join(root,'recovered/readable-webui/boosts-editor.js'),'utf8');
const ast=parsers.babel.parse(source,{});
const out=path.join(root,'recovered/boosts-source-fragments');fs.mkdirSync(out,{recursive:true});
const index=[];
const names=new Set(['wl','KU','Gle','jle','qU','HU','Dle','p4e','m4e','b4e','Mle']);
function emit(relative,value,node,kind){
 const dest=path.resolve(out,relative);
 if(!dest.startsWith(out+path.sep))throw new Error('Unsafe output path');
 if(fs.existsSync(dest) && fs.readFileSync(dest,'utf8')!==value)throw new Error('Conflicting recovered literal: '+relative);
 fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,value);
 index.push({file:path.relative(root,dest),kind,line:node.loc?.start?.line,bytes:Buffer.byteLength(value)});
}
const stack=[ast];
while(stack.length){
 const n=stack.pop();if(!n || typeof n!=='object')continue;
 if(n.type==='ObjectProperty' && n.key?.type==='StringLiteral' && n.key.value.startsWith('/templates/')){
  let value;
  if(n.value.type==='StringLiteral')value=n.value.value;
  if(n.value.type==='TemplateLiteral' && n.value.expressions.length===0)value=n.value.quasis.map(q=>q.value.cooked).join('');
  if(typeof value==='string')emit(n.key.value.slice(1),value,n,'embedded literal; recovered exactly');
 }
 if(n.type==='FunctionDeclaration' && names.has(n.id?.name))emit('functions/'+n.id.name+'.js','// Exact extracted function; surrounding bundled dependencies are required.\n'+source.slice(n.start,n.end)+'\n',n,'bundled function excerpt; minified name retained');
 for(const [k,v] of Object.entries(n)){
  if(['loc','tokens','comments','errors'].includes(k))continue;
  if(Array.isArray(v))stack.push(...v);else if(v && typeof v==='object')stack.push(v);
 }
}
fs.writeFileSync(path.join(out,'index.json'),JSON.stringify(index,null,2));
console.log('Recovered',index.length,'literal files and function excerpts');
