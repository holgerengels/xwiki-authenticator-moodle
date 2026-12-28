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

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.user.impl.xwiki.XWikiAuthServiceImpl;
import org.apache.commons.lang3.StringUtils;
import org.securityfilter.realm.SimplePrincipal;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.LocalDocumentReference;

import java.security.Principal;
import java.util.Locale;

/**
 * XWiki authentication service backed by Moodle's mobile API, synchronizing global user profiles and {@code lfs-*}
 * course groups on login.
 */
public class MoodleAuthServiceImpl extends XWikiAuthServiceImpl
{
    public static final LocalDocumentReference USERCLASS_REFERENCE =
        new LocalDocumentReference(XWiki.SYSTEM_SPACE, "XWikiUsers");

    private static final Logger LOGGER = LoggerFactory.getLogger(MoodleAuthServiceImpl.class);

    private final MoodleAuthenticator authenticator;

    private final MoodleGroupSynchronizer groupSynchronizer;

    public MoodleAuthServiceImpl()
    {
        this(new MoodleAuthenticator(), new MoodleGroupSynchronizer());
    }

    public MoodleAuthServiceImpl(MoodleAuthenticator authenticator, MoodleGroupSynchronizer groupSynchronizer)
    {
        this.authenticator = authenticator;
        this.groupSynchronizer = groupSynchronizer;
    }

    @Override
    protected boolean checkPassword(String username, String password, XWikiContext context) throws XWikiException
    {
        // Primary authentication against Moodle
        String moodleUsername = extractMoodleUsername(username).toLowerCase(Locale.ROOT);
        if (this.authenticator.authenticate(moodleUsername, password, context)) {
            return true;
        }

        // Fallback for local admin users
        return super.checkPassword(username, password, context);
    }

    @Override
    public Principal authenticate(String username, String password, XWikiContext context) throws XWikiException
    {
        if (username == null) {
            return null;
        }

        if (StringUtils.isBlank(username)) {
            context.put("message", "nousername");
            return null;
        }

        if (password == null || password.isEmpty()) {
            context.put("message", "nopassword");
            return null;
        }

        String trimmedNoSpaces = username.replaceAll(" ", "");
        if (this.isSuperAdmin(trimmedNoSpaces)) {
            return this.authenticateSuperAdmin(password, context);
        }

        LOGGER.info("context: {}", context.getWikiId());
        String rawShortUsername = extractMoodleUsername(trimmedNoSpaces);
        String susername = rawShortUsername.toLowerCase(Locale.ROOT);

        LOGGER.debug("username: {}", username);
        LOGGER.debug("susername: {}", susername);

        MoodleUserInfo moodleUser = this.authenticator.authenticateAndFetchInfo(susername, password);

        String mainWiki = context.getMainXWiki();
        String originalWikiId = context.getWikiId();
        try {
            context.setWikiId(mainWiki);
            if (moodleUser != null) {
                // Always find and create Moodle users in the main wiki to ensure global users
                LOGGER.debug("findUser [{}] in main wiki [{}]", susername, mainWiki);
                String user = findGlobalUser(susername, context);
                LOGGER.debug("user: {}", user);
                if (user == null) {
                    LOGGER.info("creating new global user: {}", susername);
                    user = createUser(susername, context);
                    user = XWiki.SYSTEM_SPACE + "." + user;
                    context.setUser(user);
                } else {
                    LOGGER.info("login from known user: {}", susername);
                }

                String userPageName = user.startsWith(XWiki.SYSTEM_SPACE + ".")
                    ? user.substring((XWiki.SYSTEM_SPACE + ".").length())
                    : user;
                DocumentReference userRef = new DocumentReference(mainWiki, XWiki.SYSTEM_SPACE, userPageName);
                syncProfileAndGroups(userRef, moodleUser, context);

                return new SimplePrincipal(mainWiki + ":" + user);
            }

            // Fallback for local XWiki users (e.g. XWiki.Admin) in main wiki without touching groups
            String localUser = findLocalFallbackUser(rawShortUsername, susername, context);
            if (localUser != null && checkLocalPassword(localUser, password, context)) {
                LOGGER.info("local fallback login for user: {}", localUser);
                return new SimplePrincipal(mainWiki + ":" + localUser);
            }
        } finally {
            context.setWikiId(originalWikiId);
        }

        LOGGER.info("login failed for incorrect password: {}", susername);
        context.put("message", "invalidcredentials");
        return null;
    }

    private String findGlobalUser(String susername, XWikiContext context) throws XWikiException
    {
        if (context.getWiki() != null) {
            String cleared = context.getWiki().clearName(susername, true, true, context);
            if (StringUtils.isNotBlank(cleared)) {
                String user = this.findUser(cleared, context);
                if (user != null || cleared.equals(susername)) {
                    return user;
                }
            }
        }
        return this.findUser(susername, context);
    }

    private String findLocalFallbackUser(String rawShortUsername, String lowerShortUsername, XWikiContext context)
        throws XWikiException
    {
        String user = this.findUser(rawShortUsername, context);
        if (user == null && !rawShortUsername.equals(lowerShortUsername)) {
            user = this.findUser(lowerShortUsername, context);
        }
        return user;
    }

    protected boolean checkLocalPassword(String userFullName, String password, XWikiContext context)
        throws XWikiException
    {
        return super.checkPassword(userFullName, password, context);
    }

    private void syncProfileAndGroups(DocumentReference userRef, MoodleUserInfo moodleUser, XWikiContext context)
    {
        try {
            syncUserProfile(userRef, moodleUser, context);
        } catch (Exception e) {
            LOGGER.error("Failed to synchronize XWiki user profile from Moodle for [{}]: {}",
                userRef, e.getMessage(), e);
        }

        if (moodleUser.courseIdNumbers() != null) {
            try {
                this.groupSynchronizer.syncGroups(userRef, moodleUser.courseIdNumbers(),
                    this.authenticator.getCourseIdPrefix(), context);
            } catch (Exception e) {
                LOGGER.error("Failed to synchronize Moodle groups for [{}]: {}", userRef, e.getMessage(), e);
            }
        }
    }

    void syncUserProfile(DocumentReference userRef, MoodleUserInfo moodleUser, XWikiContext context)
        throws XWikiException
    {
        boolean hasFirstName = StringUtils.isNotBlank(moodleUser.firstName());
        boolean hasLastName = StringUtils.isNotBlank(moodleUser.lastName());
        if (!hasFirstName && !hasLastName) {
            return;
        }

        XWiki xwiki = context.getWiki();
        XWikiDocument userDoc = xwiki.getDocument(userRef, context);
        if (userDoc == null || userDoc.isNew()) {
            return;
        }

        XWikiDocument clonedDoc = userDoc.clone();
        BaseObject userObj = clonedDoc.getXObject(USERCLASS_REFERENCE);
        if (userObj == null) {
            return;
        }

        boolean modified = false;
        if (hasFirstName) {
            String firstName = moodleUser.firstName().trim();
            if (!firstName.equals(userObj.getStringValue("first_name"))) {
                userObj.setStringValue("first_name", firstName);
                modified = true;
            }
        }
        if (hasLastName) {
            String lastName = moodleUser.lastName().trim();
            if (!lastName.equals(userObj.getStringValue("last_name"))) {
                userObj.setStringValue("last_name", lastName);
                modified = true;
            }
        }

        if (modified) {
            LOGGER.info("Updating XWiki profile name for user [{}]", userRef);
            xwiki.saveDocument(clonedDoc, "Update user name from Moodle", true, context);
        }
    }

    /**
     * Strips optional XWiki wiki/space prefixes ({@code xwiki:XWiki.user} or {@code XWiki.user}) while preserving the
     * typed Moodle login name verbatim (including characters such as {@code .}, {@code @}, or {@code :}).
     */
    static String extractMoodleUsername(String rawUsername)
    {
        if (rawUsername == null) {
            return null;
        }
        String result = rawUsername.trim();
        int xwikiPrefixIndex = StringUtils.indexOfIgnoreCase(result, XWiki.SYSTEM_SPACE + ".");
        if (xwikiPrefixIndex == 0) {
            return result.substring((XWiki.SYSTEM_SPACE + ".").length());
        }
        if (xwikiPrefixIndex > 0 && result.charAt(xwikiPrefixIndex - 1) == ':'
            && result.indexOf(':') == xwikiPrefixIndex - 1) {
            return result.substring(xwikiPrefixIndex + (XWiki.SYSTEM_SPACE + ".").length());
        }
        return result;
    }
}
