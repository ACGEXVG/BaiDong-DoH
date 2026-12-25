/* JNI declarations for EngineBridge 20261309. */
#include <jni.h>
#ifndef _Included_libengine_new
#define _Included_libengine_new
#ifdef __cplusplus
extern "C" {
#endif

/* 【v3.6.8】对齐 main.go：engineStart 为 5 业务参数（fd, tokHi, tokLo, bridgePort, mtu）。
 * 旧版头文件缺 mtu，按旧头写调用会读到垃圾值。运行时按符号名解析，本头文件仅供后续维护参考。 */
#undef Java_com_baidongdoh_pioneer_EngineBridge_engineStart
JNIEXPORT jint JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineStart
  (JNIEnv *, jobject, jint, jint, jint, jint, jint);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineStop
JNIEXPORT void JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineStop
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineNetworkChanged
JNIEXPORT void JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineNetworkChanged
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineOfferFd
JNIEXPORT jint JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineOfferFd
  (JNIEnv *, jobject, jlong, jint);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineVersion
JNIEXPORT jint JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineVersion
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_enginePackets
JNIEXPORT jlong JNICALL Java_com_baidongdoh_pioneer_EngineBridge_enginePackets
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineRelayed
JNIEXPORT jlong JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineRelayed
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineDirect
JNIEXPORT jlong JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineDirect
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineGoroutines
JNIEXPORT jint JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineGoroutines
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineUdpFlows
JNIEXPORT jint JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineUdpFlows
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineTcpFlows
JNIEXPORT jint JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineTcpFlows
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineTunWriteFails
JNIEXPORT jlong JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineTunWriteFails
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineRttSample
JNIEXPORT void JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineRttSample
  (JNIEnv *, jobject, jint, jint);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineTcpFreeze
JNIEXPORT void JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineTcpFreeze
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineSetDisguise
JNIEXPORT void JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineSetDisguise
  (JNIEnv *, jobject, jint);

#undef Java_com_baidongdoh_pioneer_EngineBridge_enginePwExempt
JNIEXPORT jint JNICALL Java_com_baidongdoh_pioneer_EngineBridge_enginePwExempt
  (JNIEnv *, jobject, jlong);

#undef Java_com_baidongdoh_pioneer_EngineBridge_enginePoisonClear
JNIEXPORT void JNICALL Java_com_baidongdoh_pioneer_EngineBridge_enginePoisonClear
  (JNIEnv *, jobject);

#undef Java_com_baidongdoh_pioneer_EngineBridge_engineWeakNetMode
JNIEXPORT void JNICALL Java_com_baidongdoh_pioneer_EngineBridge_engineWeakNetMode
  (JNIEnv *, jobject, jint);

#ifdef __cplusplus
}
#endif
#endif
