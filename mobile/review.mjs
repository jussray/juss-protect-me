import {evaluateThreat} from './generated/threat-review.mjs';
export const categories=Object.freeze(['phishing','scam','account_takeover','privacy_exposure','unsafe_network','unknown']);
const advice=Object.freeze({manual_review:'Ask a trusted person or the official service for help verifying the concern.',notify:'Review the concern with the official service.',block_navigation:'Avoid opening suspicious links. Use the official app or a known address.',revoke_session:'Review account security through the official service and ask a trusted person for help.'});
export function reviewConcern(kind,severity,confidence){
 if(!categories.includes(kind))return {status:'INVALID',authority:'NONE',evidence:'UNVERIFIED'};
 try{const r=evaluateThreat({kind,severity,confidence,summary:'Self-reported concern; no sensor evidence.'});return {status:'ADVISORY',action:r.action,advice:advice[r.action]||advice.manual_review,authority:'NONE',evidence:'UNVERIFIED'};}catch{return {status:'INVALID',authority:'NONE',evidence:'UNVERIFIED'};}
}
