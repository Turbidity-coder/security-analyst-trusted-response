import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse
} from '@simplewebauthn/server';

const encode = bytes => Buffer.from(bytes).toString('base64url');
const decode = str => Buffer.from(str,'base64url');

export async function registrationOptions({rpID,user,credentials}) {
  return generateRegistrationOptions({
    rpName:'Security Analyst — Trusted Response',rpID,
    userID:Buffer.from(user.id,'utf8'),userName:user.id,userDisplayName:'Security Analyst 演示操作员',
    attestationType:'none',
    excludeCredentials:credentials.map(c=>({id:c.id,transports:c.transports||[]})),
    authenticatorSelection:{authenticatorAttachment:'cross-platform',residentKey:'preferred',userVerification:'required'},
    supportedAlgorithmIDs:[-7,-257]
  });
}
export async function registrationVerify({attestation,expectedChallenge,expectedOrigin,rpID}) {
  const res=await verifyRegistrationResponse({response:attestation,expectedChallenge,expectedOrigin,
    expectedRPID:rpID,requireUserVerification:true});
  if(!res.verified||!res.registrationInfo)throw new Error('REGISTRATION_NOT_VERIFIED');
  const info=res.registrationInfo;
  return {id:info.credential.id,publicKey:encode(info.credential.publicKey),counter:info.credential.counter,
    transports:attestation.response?.transports||[],deviceType:info.credentialDeviceType||'unknown',backedUp:!!info.credentialBackedUp};
}
export async function authOptions({rpID,credentials}){
  return generateAuthenticationOptions({rpID,allowCredentials:credentials.map(c=>({id:c.id,transports:c.transports||[]})),
    userVerification:'required',timeout:90000});
}
export async function authVerify({assertion,expectedChallenge,expectedOrigin,rpID,credential}){
  const out=await verifyAuthenticationResponse({response:assertion,expectedChallenge,expectedOrigin,
    expectedRPID:rpID,requireUserVerification:true,
    credential:{id:credential.id,publicKey:decode(credential.publicKey),counter:credential.counter,
      transports:credential.transports||[]}});
  if(!out.verified || !out.authenticationInfo?.userVerified)throw new Error('AUTH_NOT_VERIFIED');
  return {verified:true,userVerified:out.authenticationInfo.userVerified,
    newCounter:out.authenticationInfo.newCounter,credentialId:credential.id};
}
