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

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import org.apache.commons.lang3.StringUtils;
import org.json.JSONArray;
import org.json.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

public class MoodleAuthenticator
{
    public static final String DEFAULT_BASE_URL = "https://fachnetz-bs.zsl-bw.de";

    public static final String COURSE_ID_PREFIX = "lfs-";

    private static final String MOBILE_SERVICE = "moodle_mobile_app";

    private static final int TIMEOUT_MS = 5000;

    private static final Pattern SAFE_GROUP_NAME_PATTERN = Pattern.compile("[a-z0-9_-]+");

    private static final Logger LOGGER = LoggerFactory.getLogger(MoodleAuthenticator.class);

    private final String baseUrl;

    private final String courseIdPrefix;

    public MoodleAuthenticator()
    {
        this(DEFAULT_BASE_URL, COURSE_ID_PREFIX);
    }

    public MoodleAuthenticator(String baseUrl, String courseIdPrefix)
    {
        this.baseUrl = StringUtils.stripEnd(baseUrl, "/");
        this.courseIdPrefix = courseIdPrefix.toLowerCase(Locale.ROOT);
    }

    public String getCourseIdPrefix()
    {
        return this.courseIdPrefix;
    }

    public boolean authenticate(String username, String password, XWikiContext context) throws XWikiException
    {
        return authenticateAndFetchInfo(username, password) != null;
    }

    /**
     * Authenticates the user against Moodle's mobile token endpoint and, on success, fetches the user's profile info
     * and enrolled courses matching {@link #courseIdPrefix}.
     *
     * @return {@link MoodleUserInfo} if credentials are valid, or {@code null} if authentication failed
     */
    public MoodleUserInfo authenticateAndFetchInfo(String username, String password)
    {
        String token = fetchToken(username, password);
        if (StringUtils.isBlank(token)) {
            return null;
        }

        try {
            Map<String, String> siteInfoParams = new HashMap<>();
            siteInfoParams.put("wstoken", token);
            siteInfoParams.put("wsfunction", "core_webservice_get_site_info");
            siteInfoParams.put("moodlewsrestformat", "json");

            String siteInfoResponse = postForm("/webservice/rest/server.php", siteInfoParams);
            JSONObject siteInfo = new JSONObject(siteInfoResponse);
            if (siteInfo.has("exception") || siteInfo.has("errorcode") || !siteInfo.has("userid")) {
                LOGGER.warn("Moodle core_webservice_get_site_info returned an error for user [{}]: {}",
                    username, siteInfo.optString("message", siteInfoResponse));
                return new MoodleUserInfo(-1, username, null, null, null);
            }

            int userId = siteInfo.getInt("userid");
            String firstName = StringUtils.trimToNull(siteInfo.optString("firstname", null));
            String lastName = StringUtils.trimToNull(siteInfo.optString("lastname", null));

            Set<String> courseIds = fetchEnrolledCourseIds(token, userId, username);
            return new MoodleUserInfo(userId, username, firstName, lastName, courseIds);
        } catch (Exception e) {
            LOGGER.warn("Authenticated user [{}] in Moodle, but failed to fetch user/course metadata: {}",
                username, e.getMessage(), e);
            return new MoodleUserInfo(-1, username, null, null, null);
        }
    }

    private String fetchToken(String username, String password)
    {
        try {
            Map<String, String> parameters = new HashMap<>();
            parameters.put("username", username);
            parameters.put("password", password);
            parameters.put("service", MOBILE_SERVICE);

            String content = postForm("/login/token.php", parameters);
            JSONObject jsonObject = new JSONObject(content);
            if (jsonObject.has("errorcode") || jsonObject.has("error")) {
                return null;
            }
            String token = jsonObject.optString("token", null);
            return StringUtils.isNotBlank(token) ? token : null;
        } catch (Exception e) {
            LOGGER.error("Error authenticating user [{}] against Moodle: {}", username, e.getMessage(), e);
            return null;
        }
    }

    private Set<String> fetchEnrolledCourseIds(String token, int userId, String username)
    {
        try {
            Map<String, String> coursesParams = new HashMap<>();
            coursesParams.put("wstoken", token);
            coursesParams.put("wsfunction", "core_enrol_get_users_courses");
            coursesParams.put("moodlewsrestformat", "json");
            coursesParams.put("userid", String.valueOf(userId));

            String coursesResponse = postForm("/webservice/rest/server.php", coursesParams).trim();
            if (!coursesResponse.startsWith("[")) {
                LOGGER.warn("Moodle core_enrol_get_users_courses did not return a course array for user [{}]: {}",
                    username, coursesResponse);
                return null;
            }

            JSONArray coursesArray = new JSONArray(coursesResponse);
            Set<String> matchedCourseIds = new LinkedHashSet<>();
            for (int i = 0; i < coursesArray.length(); i++) {
                JSONObject course = coursesArray.optJSONObject(i);
                if (course == null) {
                    continue;
                }
                String rawIdNumber = course.optString("idnumber", "").trim().toLowerCase(Locale.ROOT);
                if (rawIdNumber.startsWith(this.courseIdPrefix) && rawIdNumber.length() > this.courseIdPrefix.length()) {
                    if (SAFE_GROUP_NAME_PATTERN.matcher(rawIdNumber).matches()) {
                        matchedCourseIds.add(rawIdNumber);
                    } else {
                        LOGGER.warn("Skipping Moodle course idnumber [{}] with unsupported characters for user [{}]",
                            rawIdNumber, username);
                    }
                }
            }
            return Collections.unmodifiableSet(matchedCourseIds);
        } catch (Exception e) {
            LOGGER.warn("Failed to fetch enrolled Moodle courses for user [{}]: {}", username, e.getMessage(), e);
            return null;
        }
    }

    protected String postForm(String endpointPath, Map<String, String> parameters) throws IOException
    {
        HttpURLConnection con = (HttpURLConnection) URI.create(this.baseUrl + endpointPath).toURL().openConnection();
        try {
            con.setRequestMethod("POST");
            con.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
            con.setDoOutput(true);
            con.setConnectTimeout(TIMEOUT_MS);
            con.setReadTimeout(TIMEOUT_MS);

            byte[] body = getParamsString(parameters).getBytes(StandardCharsets.UTF_8);
            try (OutputStream out = con.getOutputStream()) {
                out.write(body);
                out.flush();
            }

            int status = con.getResponseCode();
            if (status < 200 || status >= 300) {
                String errorBody = readStream(con.getErrorStream());
                throw new IOException("Unexpected HTTP status " + status + " from " + endpointPath
                    + (errorBody.isEmpty() ? "" : ": " + errorBody));
            }
            return readStream(con.getInputStream());
        } finally {
            con.disconnect();
        }
    }

    private static String readStream(InputStream stream) throws IOException
    {
        if (stream == null) {
            return "";
        }
        StringBuilder content = new StringBuilder();
        try (BufferedReader in = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String inputLine;
            while ((inputLine = in.readLine()) != null) {
                content.append(inputLine);
            }
        }
        return content.toString();
    }

    public static String getParamsString(Map<String, String> params)
    {
        StringBuilder result = new StringBuilder();

        for (Map.Entry<String, String> entry : params.entrySet()) {
            result.append(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8));
            result.append("=");
            result.append(URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
            result.append("&");
        }

        String resultString = result.toString();
        return !resultString.isEmpty()
            ? resultString.substring(0, resultString.length() - 1)
            : resultString;
    }

    /**
     * Command-line test utility to verify Moodle authentication, profile lookup, and {@code lfs-*} group discovery
     * without storing credentials in source code.
     * <p>
     * Usage: {@code MoodleAuthenticator <username> [<password>] [<baseUrl>]}
     */
    public static void main(String[] args) throws IOException
    {
        String username;
        String password;
        Console console = System.console();

        if (args.length >= 1 && StringUtils.isNotBlank(args[0])) {
            username = args[0].trim();
        } else if (console != null) {
            username = StringUtils.trimToEmpty(console.readLine("Moodle username: "));
        } else {
            System.out.print("Moodle username: ");
            System.out.flush();
            BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            username = StringUtils.trimToEmpty(reader.readLine());
        }

        if (StringUtils.isBlank(username)) {
            System.err.println("Usage: MoodleAuthenticator <username> [<password>] [<baseUrl>]");
            System.exit(1);
            return;
        }

        if (args.length >= 2) {
            password = args[1];
        } else if (console != null) {
            char[] pwChars = console.readPassword("Moodle password for %s: ", username);
            password = pwChars != null ? new String(pwChars) : "";
        } else {
            System.out.print("Moodle password: ");
            System.out.flush();
            BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            password = StringUtils.defaultString(reader.readLine());
        }

        String baseUrl = (args.length >= 3 && StringUtils.isNotBlank(args[2])) ? args[2].trim() : DEFAULT_BASE_URL;
        MoodleAuthenticator authenticator = new MoodleAuthenticator(baseUrl, COURSE_ID_PREFIX);

        System.out.println("Authenticating '" + username + "' against " + baseUrl + " ...");
        MoodleUserInfo info = authenticator.authenticateAndFetchInfo(username, password);
        if (info == null) {
            System.out.println("Authentication FAILED (invalid credentials or unreachable Moodle endpoint).");
            System.exit(2);
            return;
        }

        System.out.println("Authentication SUCCEEDED:");
        System.out.println("  Moodle userId : " + info.userId());
        System.out.println("  First name    : " + StringUtils.defaultString(info.firstName(), "(none)"));
        System.out.println("  Last name     : " + StringUtils.defaultString(info.lastName(), "(none)"));
        if (info.courseIdNumbers() == null) {
            System.out.println("  LFS groups    : (course lookup failed - existing XWiki groups would be kept)");
        } else if (info.courseIdNumbers().isEmpty()) {
            System.out.println("  LFS groups    : (none matching prefix '" + COURSE_ID_PREFIX + "')");
        } else {
            System.out.println("  LFS groups    :");
            for (String courseId : info.courseIdNumbers()) {
                System.out.println("    - xwiki:XWiki." + courseId + "  (from Moodle course idnumber '" + courseId + "')");
            }
        }
    }
}
