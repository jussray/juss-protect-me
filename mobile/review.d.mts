export const categories: readonly string[];
export function reviewConcern(kind:string,severity:string,confidence:number):{status:'ADVISORY';action:string;advice:string;authority:'NONE';evidence:'UNVERIFIED'}|{status:'INVALID';authority:'NONE';evidence:'UNVERIFIED'};
