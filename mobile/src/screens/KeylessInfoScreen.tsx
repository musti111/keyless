import { useEffect, useState } from 'react';
import { StyleSheet, Text } from 'react-native';
import * as Crypto from 'expo-crypto';
import { toByteArray } from 'base64-js';
import { getKeylessIdentity } from '../crypto/identity';
import DetailPage from './DetailPage';

export default function KeylessInfoScreen({kind,onClose}:{kind:'about'|'help'|'identity';onClose:()=>void}) {
  const [identity,setIdentity]=useState<{id:string;code:string}|null>(null);
  const [error,setError]=useState(false);
  useEffect(()=>{
    let active=true;
    if(kind==='identity')void (async()=>{
      try {const value=await getKeylessIdentity(),bytes=toByteArray(value.publicKey);if(bytes.length!==32)throw Error('Invalid key');
        const digest=await Crypto.digest(Crypto.CryptoDigestAlgorithm.SHA256,new Uint8Array(bytes));
        const code=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('').match(/.{1,8}/g)!.join(' ');
        if(active)setIdentity({id:value.credentialId,code});
      }catch{if(active)setError(true);}
    })();return()=>{active=false;};
  },[kind]);
  return <DetailPage onBack={onClose}>
    <Text accessibilityRole="header" style={styles.title}>{kind==='about'?'About Keyless':kind==='help'?'Help with sign-ins':'Phone details'}</Text>
    {kind==='about'?<>
      <Text style={styles.body}>Approve sign-ins from your phone.</Text>
      <Text style={styles.heading}>Review, then approve</Text><Text style={styles.body}>Check the website and computer in each request. Approve only a sign-in you started yourself.</Text>
      <Text style={styles.heading}>Your key stays here</Text><Text style={styles.body}>Your private key stays on this phone. Opening Keyless does not approve a website sign-in.</Text>
      <Text style={styles.note}>Keyless · Version 1.0.0</Text>
    </>:kind==='help'?<>
      <Text style={styles.heading}>Can’t connect?</Text><Text style={styles.body}>Keep Keyless running on your computer and use the same Wi-Fi. Then try again from Home.</Text>
      <Text style={styles.heading}>Request expired?</Text><Text style={styles.body}>Start a new sign-in on your computer. Check its website and computer details before approving.</Text>
      <Text style={styles.heading}>Need to recover access?</Text><Text style={styles.body}>Use your saved recovery code and computer setup. Opening a recovery screen does not enable recovery.</Text>
      <Text style={styles.heading}>Waiting for a notification?</Text><Text style={styles.body}>Notifications are not enabled in this build. Keep Keyless open to check for requests.</Text>
    </>:<>
      <Text style={styles.body}>These public details identify your phone’s Keyless key. They do not reveal your private key.</Text>
      {identity?<><Text style={styles.heading}>Public-key verification code</Text><Text selectable style={styles.code}>{identity.code}</Text><Text style={styles.heading}>Credential ID</Text><Text selectable style={styles.body}>{identity.id}</Text></>:<Text accessibilityLiveRegion="polite" style={styles.body}>{error?'Could not read this phone’s public identity. Go back and try again.':'Loading phone details…'}</Text>}
    </>}
  </DetailPage>;
}
const styles=StyleSheet.create({title:{fontSize:32,fontWeight:'700',letterSpacing:-0.8,color:'#20211D'},heading:{fontSize:19,fontWeight:'600',color:'#20211D',marginTop:32},body:{fontSize:16,lineHeight:25,color:'#585A50',marginTop:12},note:{fontSize:14,color:'#585A50',marginTop:40},code:{fontSize:16,lineHeight:27,color:'#20211D',marginTop:14,fontFamily:'monospace'}});
