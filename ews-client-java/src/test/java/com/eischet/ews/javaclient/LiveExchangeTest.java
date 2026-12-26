package com.eischet.ews.javaclient;

import com.eischet.ews.api.core.ExchangeService;
import com.eischet.ews.api.core.enumeration.property.WellKnownFolderName;
import com.eischet.ews.api.core.service.folder.Folder;
import com.eischet.ews.api.credential.WebCredentials;
import org.junit.Assume;
import org.junit.Test;

import java.net.URI;
import java.nio.file.Path;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Live end-to-end test against a real Exchange server. Runs ONLY when the environment
 * provides the connection data; without it, the test is silently skipped (JUnit Assume),
 * so plain `mvn test` stays green in CI and on any machine without server access.
 *
 * Environment variables:
 *   EWS_URL       e.g. https://exchange.example.com/EWS/Exchange.asmx   (required)
 *   EWS_USER      account name, e.g. juser                              (required)
 *   EWS_PASSWORD  account password                                      (required)
 *   EWS_DOMAIN    Windows domain, e.g. CORP - a non-empty domain activates NTLM (required for NTLM)
 *   EWS_CA_PEM    optional path to a PEM (company CA or server certificate);
 *                 without it, the JVM default trust store is used.
 *
 * What to expect when it runs: with EWS_DOMAIN set and debugLogging enabled you should
 * see the three NTLM handshake legs in the log, ending in a 200 and the Inbox summary.
 */
public class LiveExchangeTest {

    private static String env(final String name) {
        return System.getenv(name);
    }

    @Test
    public void bindsInboxWithConfiguredAuthentication() throws Exception {
        Assume.assumeTrue("set EWS_URL, EWS_USER, EWS_PASSWORD (and EWS_DOMAIN for NTLM) "
                        + "to enable this live test",
                env("EWS_URL") != null && env("EWS_USER") != null && env("EWS_PASSWORD") != null);

        final JavaClient.Tls tls = env("EWS_CA_PEM") != null
                ? JavaClient.Tls.trustPemFile(Path.of(env("EWS_CA_PEM")))
                : JavaClient.Tls.systemDefault();
        final JavaClient client = JavaClient.builder()
                .allowCookies()
                .debugLogging()
                .build(tls);

        final ExchangeService service = new ExchangeService(client);
        service.setCredentials(new WebCredentials(
                env("EWS_USER"), env("EWS_PASSWORD"), env("EWS_DOMAIN")));
        service.setUrl(URI.create(env("EWS_URL")));

        final Folder inbox = Folder.bind(service, WellKnownFolderName.Inbox);
        assertNotNull(inbox);
        System.out.println("Live test OK: Inbox '" + inbox.getDisplayName()
                + "', " + inbox.getTotalCount() + " items");
        assertTrue(inbox.getTotalCount() >= 0);
    }
}
