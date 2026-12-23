/** Development-only labels for *lexical* call sites, not proof of execution. */
import type ts from "typescript";
export type SiteKind = "direct" | "guarded-direct" | "declaration";
export function releasegateNodeSites(api: typeof ts, sf: ts.SourceFile): Map<string, SiteKind> {
  const map = new Map<string, SiteKind>();
  const stack: {node:ts.Node;kind:SiteKind}[]=[{node:sf,kind:"direct"}];
  while(stack.length) {
    const {node,kind}=stack.pop()!;
    if(api.isCallExpression(node) || api.isNewExpression(node)) {
      const pos=sf.getLineAndCharacterOfPosition(node.getStart(sf));
      const own=kind==="direct"&&api.isCallExpression(node)&&node.questionDotToken?"guarded-direct":kind;
      const key=`${pos.line+1}:${pos.character+1}`;
      // Chained expressions can share their first token; bar promotion above a
      // known lexical boundary (direct and guarded otherwise share scope).
      const prior=map.get(key);
      if(!prior||prior==="direct"&&own!=="direct")map.set(key,own);
    }
    const guarded=api.isIfStatement(node)||api.isConditionalExpression(node)||api.isTryStatement(node)||
      api.isCatchClause(node)||api.isSwitchStatement(node)||api.isIterationStatement(node,false)||
      (api.isBinaryExpression(node)&&[api.SyntaxKind.AmpersandAmpersandToken,api.SyntaxKind.BarBarToken,
        api.SyntaxKind.QuestionQuestionToken].includes(node.operatorToken.kind));
    const next=kind==="declaration"||api.isFunctionLike(node)||api.isClassLike(node)||
      api.isModuleDeclaration(node)?"declaration":guarded?"guarded-direct":kind;
    api.forEachChild(node,child=>{stack.push({node:child,kind:next});});
  }
  return map;
}
