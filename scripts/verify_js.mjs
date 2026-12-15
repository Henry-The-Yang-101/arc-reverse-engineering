import fs from 'node:fs';
import {parsers} from '../tools/js/node_modules/prettier/plugins/babel.mjs';
const strip=new Set(['start','end','loc','extra','comments','leadingComments','trailingComments','innerComments','tokens','errors','__contentEnd']);
function normalize(n){
 if(Array.isArray(n))return n.map(normalize);
 if(n && typeof n==='object'){
  if(n.type==='RegExpLiteral')n={...n,flags:[...n.flags].sort().join('')};
  if((n.type==='ObjectProperty'||n.type==='ObjectMethod') && !n.computed && ['StringLiteral','NumericLiteral','Identifier'].includes(n.key?.type)){
   n={...n,key:{type:'CanonicalPropertyKey',value:String(n.key.type==='Identifier'?n.key.name:n.key.value)}};
  }
  return Object.fromEntries(Object.keys(n).filter(k=>!strip.has(k)).sort().map(k=>[k,normalize(n[k])]));
 }
 return n;
}
const original=fs.readFileSync('recovered/webui/assets/index.314f8113.js','utf8');
const formatted=fs.readFileSync('recovered/readable-webui/boosts-editor.js','utf8');
const same=JSON.stringify(normalize(parsers.babel.parse(original,{})))===JSON.stringify(normalize(parsers.babel.parse(formatted,{})));
fs.writeFileSync('evidence/js-validation.json',JSON.stringify({parser:'Prettier bundled Babel parser',ast_equivalent_after_normalizing_property_keys_regex_flag_order_and_formatting_metadata:same,original_bytes:Buffer.byteLength(original),formatted_bytes:Buffer.byteLength(formatted),runtime_tested:false},null,2));
console.log('Original and formatted Boosts JavaScript ASTs equal:',same);
if(!same)process.exitCode=1;
