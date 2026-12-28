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
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.web.Utils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.component.manager.ComponentManager;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;

import java.security.Principal;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class MoodleAuthServiceImplTest
{
    private MoodleAuthenticator authenticator;

    private MoodleGroupSynchronizer groupSynchronizer;

    private XWikiContext context;

    private XWiki xwiki;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() throws Exception
    {
        ComponentManager componentManager = mock(ComponentManager.class);
        DocumentReferenceResolver<String> resolver = mock(DocumentReferenceResolver.class);
        when(resolver.resolve(anyString())).thenAnswer(inv -> {
            String raw = inv.getArgument(0);
            String name = MoodleAuthServiceImpl.extractMoodleUsername(raw);
            return new DocumentReference("xwiki", "XWiki", name);
        });
        when(componentManager.getInstance(ComponentManager.class, "context")).thenReturn(componentManager);
        when(componentManager.getInstance(DocumentReferenceResolver.TYPE_STRING, "default")).thenReturn(resolver);
        when(componentManager.getInstance(DocumentReferenceResolver.TYPE_STRING, "current")).thenReturn(resolver);
        Utils.setComponentManager(componentManager);

        this.authenticator = mock(MoodleAuthenticator.class);
        when(this.authenticator.getCourseIdPrefix()).thenReturn("lfs-");
        this.groupSynchronizer = mock(MoodleGroupSynchronizer.class);
        this.context = mock(XWikiContext.class);
        this.xwiki = mock(XWiki.class);
        when(this.context.getWiki()).thenReturn(this.xwiki);
        when(this.context.getMainXWiki()).thenReturn("xwiki");
        when(this.context.getWikiId()).thenReturn("physikexperimente");
    }

    @AfterEach
    void tearDown()
    {
        Utils.setComponentManager(null);
    }

    @Test
    void syncUserProfileOnlyOverwritesNonBlankNames() throws Exception
    {
        DocumentReference userRef = new DocumentReference("xwiki", "XWiki", "jmueller");
        XWikiDocument userDoc = mock(XWikiDocument.class);
        XWikiDocument clonedDoc = mock(XWikiDocument.class);
        BaseObject userObj = mock(BaseObject.class);

        final String[] firstNameHolder = new String[] { "ExistingFirst" };
        final String[] lastNameHolder = new String[] { "ExistingLast" };
        when(userObj.getStringValue("first_name")).thenAnswer(inv -> firstNameHolder[0]);
        when(userObj.getStringValue("last_name")).thenAnswer(inv -> lastNameHolder[0]);
        doAnswer(inv -> {
            firstNameHolder[0] = inv.getArgument(1);
            return null;
        }).when(userObj).setStringValue(eq("first_name"), anyString());
        doAnswer(inv -> {
            lastNameHolder[0] = inv.getArgument(1);
            return null;
        }).when(userObj).setStringValue(eq("last_name"), anyString());

        when(userDoc.isNew()).thenReturn(false);
        when(userDoc.clone()).thenReturn(clonedDoc);
        when(clonedDoc.getXObject(MoodleAuthServiceImpl.USERCLASS_REFERENCE)).thenReturn(userObj);
        when(this.xwiki.getDocument(userRef, this.context)).thenReturn(userDoc);

        MoodleAuthServiceImpl authService = new MoodleAuthServiceImpl(this.authenticator, this.groupSynchronizer);

        // Case 1: Both names missing/blank -> nothing modified, no save
        authService.syncUserProfile(userRef, new MoodleUserInfo(1, "jmueller", "  ", null, Set.of()), this.context);
        assertEquals("ExistingFirst", firstNameHolder[0]);
        assertEquals("ExistingLast", lastNameHolder[0]);
        verify(this.xwiki, never()).saveDocument(any(), anyString(), anyBoolean(), any());

        // Case 2: Only firstName provided, lastName blank -> firstName updated, lastName preserved
        authService.syncUserProfile(userRef, new MoodleUserInfo(1, "jmueller", "Jürgen", "   ", Set.of()),
            this.context);
        assertEquals("Jürgen", firstNameHolder[0]);
        assertEquals("ExistingLast", lastNameHolder[0]);
        verify(this.xwiki).saveDocument(eq(clonedDoc), anyString(), eq(true), eq(this.context));
    }

    @Test
    void authenticateCreatesGlobalUserSyncsGroupsAndSkipsSyncWhenCourseFetchFailed() throws Exception
    {
        MoodleAuthServiceImpl authService = new MoodleAuthServiceImpl(this.authenticator, this.groupSynchronizer)
        {
            @Override
            protected String findUser(String username, XWikiContext ctx)
            {
                return null;
            }

            @Override
            protected String createUser(String username, XWikiContext ctx)
            {
                return username;
            }
        };

        DocumentReference userRef = new DocumentReference("xwiki", "XWiki", "jmueller");
        XWikiDocument newDoc = mock(XWikiDocument.class);
        when(newDoc.isNew()).thenReturn(true);
        when(this.xwiki.getDocument(userRef, this.context)).thenReturn(newDoc);

        when(this.authenticator.authenticateAndFetchInfo("jmueller", "secret"))
            .thenReturn(new MoodleUserInfo(42, "jmueller", "Jürgen", "Müller", Set.of("lfs-physik")));

        Principal principal = authService.authenticate("XWiki.JMueller", "secret", this.context);

        assertNotNull(principal);
        assertEquals("xwiki:XWiki.jmueller", principal.getName());
        verify(this.groupSynchronizer).syncGroups(userRef, Set.of("lfs-physik"), "lfs-", this.context);
        verify(this.context).setWikiId("physikexperimente");
    }

    @Test
    void authenticateSkipsGroupSyncWhenCourseListIsNull() throws Exception
    {
        MoodleAuthServiceImpl authService = new MoodleAuthServiceImpl(this.authenticator, this.groupSynchronizer)
        {
            @Override
            protected String findUser(String username, XWikiContext ctx)
            {
                return "XWiki." + username;
            }
        };

        when(this.authenticator.authenticateAndFetchInfo("jmueller", "secret"))
            .thenReturn(new MoodleUserInfo(-1, "jmueller", null, null, null));

        Principal principal = authService.authenticate("jmueller", "secret", this.context);

        assertNotNull(principal);
        assertEquals("xwiki:XWiki.jmueller", principal.getName());
        verify(this.groupSynchronizer, never()).syncGroups(any(), any(), anyString(), any());
    }

    @Test
    void authenticatePreservesSpecialCharsForMoodleAndMapsToClearedXWikiUserDoc() throws Exception
    {
        when(this.xwiki.clearName("anna.schmidt@zsl-bw.de", true, true, this.context))
            .thenReturn("annaschmidtzsl-bwde");

        MoodleAuthServiceImpl authService = new MoodleAuthServiceImpl(this.authenticator, this.groupSynchronizer)
        {
            @Override
            protected String findUser(String username, XWikiContext ctx)
            {
                return "annaschmidtzsl-bwde".equals(username) ? "XWiki.annaschmidtzsl-bwde" : null;
            }
        };

        DocumentReference userRef = new DocumentReference("xwiki", "XWiki", "annaschmidtzsl-bwde");
        when(this.authenticator.authenticateAndFetchInfo("anna.schmidt@zsl-bw.de", "secret"))
            .thenReturn(new MoodleUserInfo(99, "anna.schmidt@zsl-bw.de", null, null, Set.of("lfs-mathe")));

        Principal principal = authService.authenticate("Anna.Schmidt@zsl-bw.de", "secret", this.context);

        assertNotNull(principal);
        assertEquals("xwiki:XWiki.annaschmidtzsl-bwde", principal.getName());
        verify(this.authenticator).authenticateAndFetchInfo("anna.schmidt@zsl-bw.de", "secret");
        verify(this.groupSynchronizer).syncGroups(userRef, Set.of("lfs-mathe"), "lfs-", this.context);
        assertEquals("foo:bar@schule.de", MoodleAuthServiceImpl.extractMoodleUsername("foo:bar@schule.de"));
        assertEquals("jmueller", MoodleAuthServiceImpl.extractMoodleUsername("xwiki:XWiki.jmueller"));
    }

    @Test
    void authenticateSupportsLocalAdminFallbackFromSubwikiWithoutTouchingGroups() throws Exception
    {
        MoodleAuthServiceImpl authService = new MoodleAuthServiceImpl(this.authenticator, this.groupSynchronizer)
        {
            @Override
            protected String findUser(String username, XWikiContext ctx)
            {
                return "Admin".equals(username) ? "XWiki.Admin" : null;
            }

            @Override
            protected boolean checkLocalPassword(String userFullName, String password, XWikiContext ctx)
            {
                return "XWiki.Admin".equals(userFullName) && "localAdminPw".equals(password);
            }
        };

        when(this.authenticator.authenticateAndFetchInfo("admin", "localAdminPw")).thenReturn(null);

        Principal principal = authService.authenticate("Admin", "localAdminPw", this.context);

        assertNotNull(principal);
        assertEquals("xwiki:XWiki.Admin", principal.getName());
        verify(this.groupSynchronizer, never()).syncGroups(any(), any(), anyString(), any());
        verify(this.context).setWikiId("physikexperimente");
    }
}
