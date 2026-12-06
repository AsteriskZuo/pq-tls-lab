#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface SDKVerify : NSObject
/// Verbatim copy of emclient-ios EMConnectionListener::onVerifyServerCert (tag 5.2.0).
+ (BOOL)sdkVerifyChain:(NSArray<NSData *> *)derChain domain:(NSString *)domain;
/// Control: same chain, but evaluated with an SSL policy that checks the hostname.
+ (BOOL)sslPolicyVerifyChain:(NSArray<NSData *> *)derChain host:(NSString *)host;
@end

NS_ASSUME_NONNULL_END
