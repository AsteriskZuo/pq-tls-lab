#import "SDKVerify.h"
#import <Security/Security.h>
#include <string>
#include <vector>

// ---- copied from emclient-ios newSDK/HyphenateSDK/EMConnectionListener.mm (tag 5.2.0) ----
// Only change: [EMLog log:] -> NSLog.
static bool onVerifyServerCert(const std::vector<std::string>& certschain,std::string domain)
{
    CFMutableArrayRef certlist = CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks);
    for(int i = 0; i < certschain.size(); i++){
        CFDataRef dataref = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, (const uint8_t*)certschain[i].data(), certschain[i].size(), kCFAllocatorNull);
        CFArrayAppendValue(certlist, SecCertificateCreateWithData(nullptr, dataref));
    }
    SecPolicyRef policy = SecPolicyCreateBasicX509();
    SecTrustRef trustref;
    OSStatus status = SecTrustCreateWithCertificates(certlist, policy, &trustref);
    if (0 != status){
        CFRelease(certlist);
        CFRelease(policy);
        NSLog(@"create trust management object fail . status : %d",(int)status);
        return false;
    }
    bool isVerify = false;
    if (@available(iOS 12.0, *)) {
        isVerify = SecTrustEvaluateWithError(trustref, nil);
    } else {
        SecTrustResultType result;
        OSStatus status = SecTrustEvaluate(trustref, &result);
        if (status == errSecSuccess &&
            (result == kSecTrustResultProceed ||
            result == kSecTrustResultUnspecified)) {
            isVerify = true;
        }
    }
    CFRelease(certlist);
    CFRelease(policy);
    CFRelease(trustref);
    NSLog(@"Evaluates trust for the specified certificate and policies. isVerify : %d",isVerify);
    return isVerify;
}
// ---- end of copy ----

static std::vector<std::string> toVector(NSArray<NSData *> *chain) {
    std::vector<std::string> v;
    for (NSData *d in chain) v.emplace_back((const char *)d.bytes, d.length);
    return v;
}

@implementation SDKVerify
+ (BOOL)sdkVerifyChain:(NSArray<NSData *> *)derChain domain:(NSString *)domain {
    return onVerifyServerCert(toVector(derChain), std::string(domain.UTF8String));
}

+ (BOOL)sslPolicyVerifyChain:(NSArray<NSData *> *)derChain host:(NSString *)host {
    NSMutableArray *certs = [NSMutableArray array];
    for (NSData *d in derChain) {
        SecCertificateRef c = SecCertificateCreateWithData(nullptr, (__bridge CFDataRef)d);
        if (c) [certs addObject:(__bridge_transfer id)c];
    }
    SecPolicyRef policy = SecPolicyCreateSSL(true, (__bridge CFStringRef)host);
    SecTrustRef trust = nullptr;
    if (SecTrustCreateWithCertificates((__bridge CFArrayRef)certs, policy, &trust) != errSecSuccess) {
        CFRelease(policy);
        return NO;
    }
    CFErrorRef err = nullptr;
    bool ok = SecTrustEvaluateWithError(trust, &err);
    if (err) {
        NSLog(@"ssl policy (%@): %@", host, (__bridge NSError *)err);
        CFRelease(err);
    }
    CFRelease(trust);
    CFRelease(policy);
    return ok;
}
@end
