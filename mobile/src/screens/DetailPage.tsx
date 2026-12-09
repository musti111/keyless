import { ReactNode } from 'react';
import { SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';

export default function DetailPage({children,onBack,backDisabled=false}:{children:ReactNode;onBack:()=>void;backDisabled?:boolean}) {
  return <SafeAreaView style={styles.page}>
    <StatusBar style="dark" />
    <View style={styles.navigation}><TouchableOpacity accessibilityRole="button" accessibilityLabel="Back" accessibilityState={{disabled:backDisabled}} disabled={backDisabled} onPress={onBack} style={[styles.back,backDisabled&&{opacity:0.4}]}><Text style={styles.backText}>‹ Back</Text></TouchableOpacity><Text style={styles.brand}>Keyless</Text></View>
    <ScrollView contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">{children}</ScrollView>
  </SafeAreaView>;
}
const styles=StyleSheet.create({page:{flex:1,backgroundColor:'#F6F6F0'},brand:{fontSize:16,fontWeight:'600',color:'#414338'},navigation:{flexDirection:'row',alignItems:'center',justifyContent:'space-between',borderBottomWidth:StyleSheet.hairlineWidth,borderColor:'#DADBD2',paddingHorizontal:20,paddingTop:4,paddingBottom:8},back:{minHeight:48,alignSelf:'flex-start',justifyContent:'center',paddingHorizontal:8},backText:{fontSize:17,color:'#20211D'},content:{paddingHorizontal:28,paddingTop:16,paddingBottom:40}});
