import android.net.http.X509TrustManagerExtensions;
import android.text.TextUtils;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Does the SDK's msync certificate check on Android look at the hostname?
 *
 * verifyServerCert / convertToCerts / getSystemDefaultTrustManager are copied from emclient-android
 * (tag SDK_5.2.1): EMClient.MyConnectionListener.verifyServerCert and util/EasyUtils.
 * Only change: EMLog -> System.out.
 *
 * Input: PEM chains captured by core/msync_tls, i.e. exactly what the SDK core passes over JNI.
 *   adb shell CLASSPATH=/data/local/tmp/hostcheck/hostcheck.dex app_process /system/bin HostCheck /data/local/tmp/hostcheck
 */
public class HostCheck {
    static final String TAG = "HostCheck";

    // ---- copied from EMClient.MyConnectionListener.verifyServerCert ----
    public static boolean verifyServerCert(List<String> certschain, String domain) {
        if (certschain == null) {
            System.out.println("List<String> certschain : null ");
            return false;
        }
        if (TextUtils.isEmpty(domain)) {
            System.out.println("domain is empty or null ");
            return false;
        }
        X509Certificate[] certsArray = convertToCerts(certschain);
        try {
            X509TrustManager x509TrustManager = getSystemDefaultTrustManager();
            X509TrustManagerExtensions managerExtensions = new X509TrustManagerExtensions(x509TrustManager);
            managerExtensions.checkServerTrusted(certsArray, certsArray[0].getType(), domain);
        } catch (Exception e) {
            System.out.println("    (" + e.getClass().getSimpleName() + ": " + e.getMessage() + ")");
            return false;
        }
        return true;
    }

    // ---- copied from EasyUtils.convertToCerts ----
    public static X509Certificate[] convertToCerts(List<String> certschain) {
        List<X509Certificate> certificates = new ArrayList<>();
        InputStream is = null;
        for (int i = 0; i < certschain.size(); i++) {
            String certString = certschain.get(i);
            try {
                is = new ByteArrayInputStream(certString.getBytes(StandardCharsets.UTF_8));
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate ca = (X509Certificate) cf.generateCertificate(is);
                certificates.add(ca);
            } catch (Exception e) {
                System.out.println(e.getMessage());
            } finally {
                if (is != null) {
                    try { is.close(); } catch (IOException e) { }
                }
            }
        }
        X509Certificate[] certsArray = new X509Certificate[certificates.size()];
        certificates.toArray(certsArray);
        return certsArray;
    }

    // ---- copied from EasyUtils.getSystemDefaultTrustManager ----
    public static X509TrustManager getSystemDefaultTrustManager() {
        try {
            TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            trustManagerFactory.init((KeyStore) null);
            TrustManager[] trustManagers = trustManagerFactory.getTrustManagers();
            for (int i = 0; i < trustManagers.length; i++) {
                if (trustManagers[i] instanceof X509TrustManager) {
                    return (X509TrustManager) trustManagers[i];
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
        return null;
    }
    // ---- end of copy ----

    /** Control: the platform's own HTTPS hostname verifier (what HttpsURLConnection uses). */
    static String hostnameVerifierControl(X509Certificate leaf, String host) {
        try {
            Class<?> c = Class.forName("com.android.okhttp.internal.tls.OkHostnameVerifier");
            Object inst = c.getField("INSTANCE").get(null);
            Method m = c.getMethod("verify", String.class, X509Certificate.class);
            return String.valueOf(m.invoke(inst, host, leaf));
        } catch (Throwable t) {
            return "n/a (" + t.getClass().getSimpleName() + ")";
        }
    }

    public static void main(String[] args) throws Exception {
        File dir = new File(args.length > 0 ? args[0] : "/data/local/tmp/hostcheck");
        System.out.println("platform Android " + android.os.Build.VERSION.RELEASE
                + " (API " + android.os.Build.VERSION.SDK_INT + ")");
        System.out.println("trust manager " + getSystemDefaultTrustManager().getClass().getName());
        String[] domains = {"tcp:39.107.10.65", "msync-im1.easemob.com", "github.com"};
        for (String name : new String[]{"github", "baidu", "selfsigned"}) {
            File[] files = new File(dir, name).listFiles((d, n) -> n.endsWith(".pem"));
            Arrays.sort(files);
            List<String> chain = new ArrayList<>();
            for (File f : files) chain.add(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
            for (String d : domains) {
                System.out.println("sdk  chain=" + name + " domain=" + d + " -> " + verifyServerCert(chain, d));
            }
            X509Certificate leaf = convertToCerts(chain)[0];
            for (String h : new String[]{"msync-im1.easemob.com", "github.com", "baidu.com"}) {
                System.out.println("hostname-verifier chain=" + name + " host=" + h + " -> " + hostnameVerifierControl(leaf, h));
            }
        }
    }
}
