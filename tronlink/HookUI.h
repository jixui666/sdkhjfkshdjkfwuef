//
//  HookUI.h — 精确捕获 TronLink 的密码输入（零代码改写，不动 __TEXT）
//
//  为什么只做 UI 捕获，不复刻 tp 的 PBKDF2 interpose：
//    TronLink（com.tronlink.hdwallet）的库是 GRDB + SQLCipher，
//    密码先经 PBKDF2-HMAC-SHA256 派生再开库。它的实现可能在 Swift/ObjC 混编里，
//    直接 interpose CommonCrypto 的 ABI 风险高（tp 上就踩过 CryptoSwift 的坑）。
//    安全文本框（isSecureTextEntry）是 ObjC 方法，method_setImplementation
//    只改方法表（__DATA），不触发 AMFI，捕获到的候选密码由服务端再验证，
//    验证不过不影响结果。
//
//  落盘位置（服务端 photonote 会去容器里读）：
//    Documents/_tl_pw_cand.txt   最近若干个候选密码（去重、按时间倒序）
//    Documents/_tl_ui_status.txt 钩子安装状态
//    Documents/_tl_boot.txt      容器结构 + 状态快照
//
#import <Foundation/Foundation.h>

void TLHookUIInstall(void);
NSString *TLHookUIStatus(void);
