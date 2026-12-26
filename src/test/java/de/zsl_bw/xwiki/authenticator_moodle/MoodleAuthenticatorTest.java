/*
 * See the NOTICE file distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as
 * published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * This software is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this software; if not, write to the Free
 * Software Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA
 * 02110-1301 USA, or see the FSF site: http://www.fsf.org.
 */
package de.zsl_bw.xwiki.authenticator_moodle;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MoodleAuthenticatorTest
{
    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    private HttpServer server;

    private String baseUrl;

    @BeforeEach
    void setUp() throws IOException
    {
        this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        this.baseUrl = "http://127.0.0.1:" + this.server.getAddress().getPort();
    }

    @AfterEach
    void tearDown()
    {
        if (this.server != null) {
            this.server.stop(0);
        }
    }

    @Test
    void authenticateAndFetchInfoExtractsProfileAndFilteredLfsCourses() throws Exception
    {
        AtomicReference<String> tokenMethod = new AtomicReference<>();
        this.server.createContext("/login/token.php", exchange -> {
            tokenMethod.set(exchange.getRequestMethod());
            Map<String, String> params = parseFormBody(exchange);
            if ("jmueller".equals(params.get("username"))
                && "secret".equals(params.get("password"))
                && "moodle_mobile_app".equals(params.get("service"))) {
                respondJson(exchange, 200, "{\"token\":\"tok-123\"}");
            } else {
                respondJson(exchange, 200, "{\"error\":\"Invalid login\",\"errorcode\":\"invalidlogin\"}");
            }
        });

        this.server.createContext("/webservice/rest/server.php", exchange -> {
            Map<String, String> params = parseFormBody(exchange);
            assertEquals("tok-123", params.get("wstoken"));
            assertEquals("json", params.get("moodlewsrestformat"));
            String fn = params.get("wsfunction");
            if ("core_webservice_get_site_info".equals(fn)) {
                respondJson(exchange, 200,
                    "{\"userid\":42,\"username\":\"jmueller\",\"firstname\":\"Jürgen \",\"lastname\":\" Müller\"}");
            } else if ("core_enrol_get_users_courses".equals(fn)) {
                assertEquals("42", params.get("userid"));
                respondJson(exchange, 200, "["
                    + "{\"id\":10,\"shortname\":\"Mathe\",\"idnumber\":\"lfs-mathe\"},"
                    + "{\"id\":11,\"shortname\":\"Physik\",\"idnumber\":\"LFS-Physik\"},"
                    + "{\"id\":12,\"shortname\":\"Englisch Kurs\",\"idnumber\":\"englisch-10a\"},"
                    + "{\"id\":13,\"shortname\":\"Ohne ID\",\"idnumber\":\"\"},"
                    + "{\"id\":14,\"shortname\":\"Nur Prefix\",\"idnumber\":\"lfs-\"},"
                    + "{\"id\":15,\"shortname\":\"Ungültig\",\"idnumber\":\"lfs-bad:char\"}"
                    + "]");
            } else {
                respondJson(exchange, 400, "{\"errorcode\":\"unknownfunction\"}");
            }
        });
        this.server.start();

        MoodleAuthenticator authenticator = new MoodleAuthenticator(this.baseUrl, "lfs-");

        MoodleUserInfo info = authenticator.authenticateAndFetchInfo("jmueller", "secret");
        assertNotNull(info);
        assertEquals("POST", tokenMethod.get());
        assertEquals(42, info.userId());
        assertEquals("Jürgen", info.firstName());
        assertEquals("Müller", info.lastName());
        assertEquals(Set.of("lfs-mathe", "lfs-physik"), info.courseIdNumbers());
        assertTrue(authenticator.authenticate("jmueller", "secret", null));
        assertEquals(2, this.logCapture.size());
        assertTrue(this.logCapture.getMessage(0).contains("lfs-bad:char"));
        assertTrue(this.logCapture.getMessage(1).contains("lfs-bad:char"));
    }

    @Test
    void authenticateAndFetchInfoReturnsNullOnInvalidCredentials() throws Exception
    {
        this.server.createContext("/login/token.php", exchange ->
            respondJson(exchange, 200, "{\"error\":\"Invalid login\",\"errorcode\":\"invalidlogin\"}"));
        this.server.start();

        MoodleAuthenticator authenticator = new MoodleAuthenticator(this.baseUrl, "lfs-");

        assertNull(authenticator.authenticateAndFetchInfo("jmueller", "wrong"));
        assertFalse(authenticator.authenticate("jmueller", "wrong", null));
    }

    @Test
    void authenticateAndFetchInfoNormalizesBlankNamesAndPreservesLoginOnCourseFetchError()
    {
        this.server.createContext("/login/token.php", exchange ->
            respondJson(exchange, 200, "{\"token\":\"tok-456\"}"));
        this.server.createContext("/webservice/rest/server.php", exchange -> {
            Map<String, String> params = parseFormBody(exchange);
            String fn = params.get("wsfunction");
            if ("core_webservice_get_site_info".equals(fn)) {
                respondJson(exchange, 200, "{\"userid\":7,\"firstname\":\"   \",\"lastname\":\"\"}");
            } else {
                // Simulate Moodle REST exception object instead of JSON array
                respondJson(exchange, 200, "{\"exception\":\"moodle_exception\",\"errorcode\":\"accessexception\"}");
            }
        });
        this.server.start();

        MoodleAuthenticator authenticator = new MoodleAuthenticator(this.baseUrl, "lfs-");

        MoodleUserInfo info = authenticator.authenticateAndFetchInfo("user7", "pw");
        assertNotNull(info);
        assertEquals(7, info.userId());
        assertNull(info.firstName());
        assertNull(info.lastName());
        assertNull(info.courseIdNumbers(), "Failed course fetch must yield null so existing groups are not wiped");
        assertEquals(1, this.logCapture.size());
        assertTrue(this.logCapture.getMessage(0).contains("core_enrol_get_users_courses"));
    }

    private static Map<String, String> parseFormBody(HttpExchange exchange) throws IOException
    {
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        Map<String, String> params = new HashMap<>();
        if (body.isEmpty()) {
            return params;
        }
        for (String pair : body.split("&")) {
            int idx = pair.indexOf('=');
            if (idx > 0) {
                String key = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8);
                String val = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8);
                params.put(key, val);
            }
        }
        return params;
    }

    private static void respondJson(HttpExchange exchange, int status, String json) throws IOException
    {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}
