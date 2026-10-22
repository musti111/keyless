import { useEffect, useRef, useState } from 'react';
import { AccessibilityInfo, Animated, AppState, SafeAreaView, ScrollView, StyleSheet, Text, TouchableOpacity, useWindowDimensions, View } from 'react-native';
import { StatusBar } from 'expo-status-bar';

const slides = [
  { label: 'MEET KEYLESS', title: 'Your phone.\nYour way in.', body: 'A simpler way to approve sign-ins. Keep your key on your phone, and stay in control.' },
  { label: 'YOU MAKE THE CALL', title: 'One look.\nYour approval.', body: 'Review the website and computer first. Then confirm with your phone’s biometrics.' },
  { label: 'PLAN AHEAD', title: 'A backup plan.\nPeace of mind.', body: 'Set up recovery before you need it. Keep your recovery code somewhere safe, away from your phone.' },
];

export default function WelcomeScreen({ onContinue, returning = false }: { onContinue: () => void; returning?: boolean }) {
  const { width, height } = useWindowDimensions();
  const pager = useRef<ScrollView>(null);
  const [page, setPage] = useState(0);
  const [reduceMotion, setReduceMotion] = useState(true);
  const [active, setActive] = useState(AppState.currentState === 'active');
  const float = useRef(new Animated.Value(0)).current;
  useEffect(() => {
    let alive = true;
    void AccessibilityInfo.isReduceMotionEnabled().then(value => { if (alive) setReduceMotion(value); }).catch(() => {});
    const motion = AccessibilityInfo.addEventListener('reduceMotionChanged', setReduceMotion);
    const state = AppState.addEventListener('change', value => setActive(value === 'active'));
    return () => { alive = false; motion.remove(); state.remove(); };
  }, []);
  useEffect(() => {
    if (reduceMotion || !active) { float.setValue(0); return; }
    const animation = Animated.loop(Animated.sequence([
      Animated.timing(float, { toValue: 1, duration: 2200, useNativeDriver: true, isInteraction: false }),
      Animated.timing(float, { toValue: 0, duration: 2200, useNativeDriver: true, isInteraction: false }),
    ]));
    animation.start(); return () => animation.stop();
  }, [active, reduceMotion, float]);
  useEffect(() => { pager.current?.scrollTo({ x: page * width, animated: false }); }, [width]);
  function go(index: number) { setPage(index); pager.current?.scrollTo({ x: index * width, animated: !reduceMotion }); }
  const artSize = Math.min(width - 72, height < 720 ? 220 : 300);
  return <SafeAreaView style={styles.page}>
    <StatusBar style="light" />
    <View style={styles.header}><Text style={styles.brand}>keyless<Text style={styles.brandDot}>.</Text></Text><TouchableOpacity accessibilityRole="button" accessibilityLabel="Skip introduction" onPress={onContinue} style={styles.skip}><Text style={styles.muted}>Skip intro ↗</Text></TouchableOpacity></View>
    <ScrollView contentContainerStyle={styles.vertical} bounces={false}>
      <ScrollView ref={pager} horizontal pagingEnabled showsHorizontalScrollIndicator={false} style={{ width }} onMomentumScrollEnd={event=>setPage(Math.max(0,Math.min(2,Math.round(event.nativeEvent.contentOffset.x / width))))}>
        {slides.map((slide, index)=><View key={slide.label} style={[styles.slide,{width}]} accessibilityElementsHidden={page!==index} importantForAccessibility={page===index?'auto':'no-hide-descendants'}>
          <View style={[styles.art,{width:artSize,height:artSize}]} accessible={false} accessibilityElementsHidden importantForAccessibility="no-hide-descendants">
            <View style={styles.orbit}/><View style={styles.innerOrbit}/>
            <Animated.View style={[styles.phone,{transform:[{translateY:float.interpolate({inputRange:[0,1],outputRange:[0,-10]})},{rotate:index===1?'7deg':'-8deg'}]}]}>
              <View style={styles.notch}/><View style={styles.mark}><Text style={styles.markText}>{index===0?'k':index===1?'✓':'↗'}</Text></View>
              <View style={styles.line}/><View style={[styles.line,{width:42,opacity:0.35}]}/>
            </Animated.View>
            <Animated.View style={[styles.chip,{transform:[{translateY:float.interpolate({inputRange:[0,1],outputRange:[0,7]})}]}]}><View style={styles.dot}/><Text style={styles.chipText}>{index===0?'Your key stays with you':index===1?'You approve each sign-in':'Recovery starts with you'}</Text></Animated.View>
            <View style={styles.spark}><Text style={styles.sparkText}>✳</Text></View>
          </View>
          <Text style={styles.label}>{slide.label}</Text><Text accessibilityRole="header" style={styles.title}>{slide.title}</Text><Text style={styles.body}>{slide.body}</Text>
        </View>)}
      </ScrollView>
      <View style={styles.footer}>
        <View style={styles.dots}>{slides.map((slide,index)=><TouchableOpacity key={slide.label} onPress={()=>go(index)} accessibilityRole="button" accessibilityLabel={`Slide ${index+1} of 3: ${slide.label}`} accessibilityState={{selected:page===index}} style={styles.dotTarget}><View style={[styles.pageDot,page===index&&styles.selectedDot]}/></TouchableOpacity>)}</View>
        <TouchableOpacity accessibilityRole="button" onPress={()=>page<2?go(page+1):onContinue()} style={styles.primary}><Text style={styles.primaryText}>{page<2?'Next':returning?'Continue to Keyless':'Get started'}  →</Text></TouchableOpacity>
        {returning?<TouchableOpacity accessibilityRole="button" onPress={onContinue} style={styles.secondary}><Text style={styles.secondaryText}>Already set up? Go to Keyless</Text></TouchableOpacity>:<Text style={styles.note}>Next, we’ll help you set up this phone.</Text>}
      </View>
    </ScrollView>
  </SafeAreaView>;
}
const styles=StyleSheet.create({
 page:{flex:1,backgroundColor:'#111510'},header:{flexDirection:'row',justifyContent:'space-between',alignItems:'center',paddingHorizontal:26,paddingVertical:12},brand:{fontSize:28,fontWeight:'800',color:'#FAFAF2',letterSpacing:-1.5},brandDot:{color:'#D5F878'},skip:{minHeight:44,justifyContent:'center',paddingHorizontal:8},muted:{color:'#BAC2B4',fontSize:14},vertical:{flexGrow:1,paddingBottom:22},slide:{alignItems:'center',paddingHorizontal:28,paddingBottom:12},art:{alignItems:'center',justifyContent:'center',marginVertical:12},orbit:{position:'absolute',width:'98%',height:'98%',borderWidth:1,borderColor:'#34432A',borderRadius:200},innerOrbit:{position:'absolute',width:'74%',height:'74%',borderWidth:1,borderColor:'#293223',borderRadius:200,backgroundColor:'#192115'},phone:{width:116,height:176,borderRadius:28,backgroundColor:'#242C21',borderWidth:2,borderColor:'#657653',alignItems:'center',paddingTop:10},notch:{width:34,height:5,borderRadius:4,backgroundColor:'#111510'},mark:{marginTop:24,width:64,height:64,borderRadius:22,backgroundColor:'#D5F878',alignItems:'center',justifyContent:'center'},markText:{fontSize:44,fontWeight:'700',color:'#17200C'},line:{width:64,height:5,backgroundColor:'#738265',borderRadius:4,marginTop:13},chip:{position:'absolute',bottom:14,right:-6,flexDirection:'row',alignItems:'center',gap:8,padding:13,backgroundColor:'#F6F8EF',borderRadius:15},chipText:{fontSize:12,fontWeight:'600',color:'#25311C'},dot:{width:7,height:7,borderRadius:4,backgroundColor:'#658E2B'},spark:{position:'absolute',top:12,left:15},sparkText:{color:'#D5F878',fontSize:43},label:{fontSize:11,letterSpacing:2,color:'#D5F878',fontWeight:'700',marginTop:18},title:{fontSize:40,lineHeight:45,letterSpacing:-1.5,color:'#FAFAF2',fontWeight:'700',textAlign:'center',marginTop:14},body:{color:'#BAC2B4',fontSize:16,lineHeight:24,textAlign:'center',marginTop:16,maxWidth:330},footer:{paddingHorizontal:28,marginTop:'auto'},dots:{flexDirection:'row',justifyContent:'center',marginVertical:10},dotTarget:{width:44,height:44,alignItems:'center',justifyContent:'center'},pageDot:{width:7,height:7,borderRadius:5,backgroundColor:'#525C48'},selectedDot:{width:24,backgroundColor:'#D5F878'},primary:{backgroundColor:'#D5F878',borderRadius:18,minHeight:58,padding:16,alignItems:'center',justifyContent:'center'},primaryText:{fontSize:17,fontWeight:'700',color:'#17200C'},secondary:{minHeight:48,alignItems:'center',justifyContent:'center',padding:12},secondaryText:{color:'#D5DDCE',fontSize:14,textAlign:'center'},note:{color:'#BAC2B4',fontSize:13,textAlign:'center',marginTop:18}
});
