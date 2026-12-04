import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * Android system-TLS probe (HttpsURLConnection, as the SDK uses).
 * Run with app_process so no APK is needed:
 *   adb shell CLASSPATH=/data/local/tmp/pqlab/probe.dex app_process /system/bin Probe /data/local/tmp/pqlab
 *
 * Stages per scenario:
 *   ca_parse : CertificateFactory("X.509") can parse the CA (algorithm known to the platform?)
 *   request  : HTTPS GET completed (TLS handshake incl. signature check + chain validation)
 */
public class Probe {
    static final String HOST = "10.0.2.2"; // emulator alias for the host machine
    static final Object[][] SCENARIOS = {
        {"rsa2048", 8443, "rsa2048"},
        {"p256", 8444, "p256"},
        {"p521-tls13", 8445, "p521"},
        {"p521-tls12", 8446, "p521"},
        {"mldsa44", 8447, "mldsa44"},
        {"mldsa65", 8448, "mldsa65"},
        {"mldsa87", 8449, "mldsa87"},
        {"pqkex-only", 8450, "rsa2048"},
    };

    public static void main(String[] args) throws Exception {
        String dir = args.length > 0 ? args[0] : "/data/local/tmp/pqlab";
        System.out.println("platform Android " + android.os.Build.VERSION.RELEASE
                + " (API " + android.os.Build.VERSION.SDK_INT + ")");
        for (Provider p : Security.getProviders()) {
            if (p.getName().contains("OpenSSL") || p.getName().contains("Conscrypt")) {
                System.out.println("provider " + p.getName() + " " + p.getInfo());
            }
        }
        for (Object[] s : SCENARIOS) {
            String name = (String) s[0];
            int port = (Integer) s[1];
            String ca = (String) s[2];
            System.out.println(String.format("%-11s %s", name, probe(port, dir + "/" + ca + "-ca.der")));
        }
        System.exit(0); // HttpURLConnection pool threads would otherwise keep app_process alive
    }

    static String probe(int port, String caPath) {
        X509Certificate caCert;
        try {
            byte[] der = Files.readAllBytes(Paths.get(caPath));
            caCert = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(der));
        } catch (Exception e) {
            return "ca_parse=FAIL(" + oneLine(e) + ") request=SKIPPED";
        }
        String caInfo = "ca_parse=OK(" + caCert.getPublicKey().getAlgorithm() + ")";
        try {
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            ks.setCertificateEntry("ca", caCert);
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tmf.getTrustManagers(), null);

            HttpsURLConnection c = (HttpsURLConnection) new URL("https://" + HOST + ":" + port + "/").openConnection();
            c.setSSLSocketFactory(ctx.getSocketFactory());
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            int code = c.getResponseCode();
            String cipher = c.getCipherSuite();
            try (InputStream in = c.getInputStream()) { while (in.read() != -1) { } }
            c.disconnect();
            return caInfo + " request=OK(" + code + ") cipher=" + cipher;
        } catch (Exception e) {
            return caInfo + " request=FAIL(" + oneLine(e) + ")";
        }
    }

    /** Exception class plus the BoringSSL reason codes, without addresses and paths. */
    static String oneLine(Throwable e) {
        String msg = String.valueOf(e.getMessage());
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("OPENSSL_internal:([A-Z0-9_]+)").matcher(msg);
        StringBuilder codes = new StringBuilder();
        while (m.find()) codes.append(codes.length() == 0 ? "" : ",").append(m.group(1));
        return e.getClass().getSimpleName() + ": " + (codes.length() > 0 ? codes : msg.replace('\n', ' '));
    }
}
