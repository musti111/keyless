import { ReactNode } from 'react';
import { SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';

export default function DetailPage({children,onBack,backDisabled=false}:{children:ReactNode;onBack:()=>void;backDisabled?:boolean}) {
  return <SafeAreaView style={styles.page}>
    <StatusBar style="dark" />
    <View style={styles.navigation}><TouchableOpacity accessibilityRole="button" accessibilityLabel="Back" accessibilityState={{disabled:backDisabled}} disabled={backDisabled} onPress={onBack} style={[styles.back,backDisabled&&{opacity:0.4}]}><Text style={styles.backText}>‹ Back</Text></TouchableOpacity></View>
    <ScrollView contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">{children}</ScrollView>
  </SafeAreaView>;
}
const styles=StyleSheet.create({page:{flex:1,backgroundColor:'#F7F7FA'},navigation:{paddingHorizontal:20,paddingTop:4,paddingBottom:8},back:{minHeight:48,alignSelf:'flex-start',justifyContent:'center',paddingHorizontal:8},backText:{fontSize:17,color:'#111'},content:{paddingHorizontal:28,paddingTop:16,paddingBottom:40}});
