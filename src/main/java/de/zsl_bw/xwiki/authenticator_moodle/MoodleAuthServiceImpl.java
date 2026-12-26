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
        if (this.authenticator.authenticate(username, password, context)) {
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

        username = username.toLowerCase();

        if (StringUtils.isBlank(username)) {
            context.put("message", "nousername");
            return null;
        } else if (password != null && !password.isEmpty()) {
            String cannonicalUsername = username.replaceAll(" ", "");
            if (this.isSuperAdmin(cannonicalUsername)) {
                return this.authenticateSuperAdmin(password, context);
            } else {
                LOGGER.info("context: {}", context.getWikiId());
                String susername = extractShortUsername(cannonicalUsername);

                LOGGER.debug("username: {}", username);
                LOGGER.debug("susername: {}", susername);

                MoodleUserInfo moodleUser = this.authenticator.authenticateAndFetchInfo(susername, password);
                boolean authenticatedLocally =
                    moodleUser == null && super.checkPassword(username, password, context);

                if (moodleUser != null || authenticatedLocally) {
                    // Always find and create users in the main wiki to ensure global users
                    String mainWiki = context.getMainXWiki();
                    String originalWikiId = context.getWikiId();
                    String user;
                    try {
                        context.setWikiId(mainWiki);
                        LOGGER.debug("findUser [{}] in main wiki [{}]", susername, mainWiki);
                        user = this.findUser(susername, context);
                        LOGGER.debug("user: {}", user);
                        if (user == null) {
                            LOGGER.info("creating new global user: {}", susername);
                            user = createUser(susername, context);
                            user = XWiki.SYSTEM_SPACE + "." + user;
                            context.setUser(user);
                        } else {
                            LOGGER.info("login from known user: {}", susername);
                        }

                        if (moodleUser != null) {
                            String userPageName = user.startsWith(XWiki.SYSTEM_SPACE + ".")
                                ? user.substring((XWiki.SYSTEM_SPACE + ".").length())
                                : user;
                            DocumentReference userRef =
                                new DocumentReference(mainWiki, XWiki.SYSTEM_SPACE, userPageName);
                            syncProfileAndGroups(userRef, moodleUser, context);
                        }
                    } finally {
                        context.setWikiId(originalWikiId);
                    }
                    return new SimplePrincipal(mainWiki + ":" + user);
                } else {
                    LOGGER.info("login failed for incorrect password: {}", username);
                    context.put("message", "invalidcredentials");
                    return null;
                }
            }
        } else {
            context.put("message", "nopassword");
            return null;
        }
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

    static String extractShortUsername(String canonicalUsername)
    {
        int dotIndex = canonicalUsername.indexOf('.');
        int colonIndex = canonicalUsername.indexOf(':');
        if (dotIndex != -1) {
            return canonicalUsername.substring(dotIndex + 1);
        } else if (colonIndex > 0) {
            return canonicalUsername.substring(colonIndex + 1);
        }
        return canonicalUsername;
    }
}
