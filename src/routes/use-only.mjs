import express from 'express';
/** Exposes only the fixed use-only run operation when a trusted native host
 * passes a service and its canonical Auth middleware. Never enroll via HTTP. */
export function createUseOnlyRouter({service,requireAuth}={}){
 if(typeof service?.run!=='function'||typeof requireAuth!=='function')throw Error('Trusted native host required');
 const router=express.Router();
 router.post('/api/plugins/auth/use-only/run',requireAuth,express.json({limit:'4kb',strict:true}),async(req,res)=>{
  res.set('Cache-Control','no-store');
  try{
   const match=/^Bearer (tr_[A-Za-z0-9_-]{43})$/.exec(req.headers.authorization??'');
   if(!match||req.auth?.type!=='pat')return res.status(403).json({ok:false,code:'caller_denied'});
   const result=await service.run(req.body,{auth:req.auth,bearer:match[1]});
   return res.status(result.ok?200:result.code==='invalid_request'?400:403).json(result);
  }catch{return res.status(503).json({ok:false,code:'service_unavailable'});}
 });
 // Framework body parse failures have no raw reflected message or body.
 router.use((error,_req,res,next)=>{if(!error)return next();return res.status(400).json({ok:false,code:'invalid_request'});});
 return router;
}
