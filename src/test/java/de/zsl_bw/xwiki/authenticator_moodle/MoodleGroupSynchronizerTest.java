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
import com.xpn.xwiki.user.api.XWikiGroupService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.model.reference.DocumentReference;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class MoodleGroupSynchronizerTest
{
    private XWikiContext context;

    private XWiki xwiki;

    private XWikiGroupService groupService;

    private MoodleGroupSynchronizer synchronizer;

    @BeforeEach
    void setUp() throws Exception
    {
        this.context = mock(XWikiContext.class);
        this.xwiki = mock(XWiki.class);
        this.groupService = mock(XWikiGroupService.class);
        when(this.context.getWiki()).thenReturn(this.xwiki);
        when(this.context.getWikiId()).thenReturn("physikexperimente");
        when(this.xwiki.getGroupService(this.context)).thenReturn(this.groupService);

        this.synchronizer = new MoodleGroupSynchronizer();
    }

    @Test
    void syncGroupsCreatesNewGroupWithPlaceholderAndAddsMember() throws Exception
    {
        DocumentReference userRef = new DocumentReference("xwiki", "XWiki", "jmueller");
        DocumentReference physikGroupRef = new DocumentReference("xwiki", "XWiki", "lfs-physik");

        FakeGroupDoc physikDoc = new FakeGroupDoc(physikGroupRef);
        when(this.xwiki.getDocument(physikGroupRef, this.context)).thenReturn(physikDoc.doc);
        when(this.groupService.getAllGroupsReferencesForMember(userRef, 0, 0, this.context)).thenReturn(List.of());

        this.synchronizer.syncGroups(userRef, Set.of("lfs-physik"), "lfs-", this.context);

        verify(this.context).setWikiId("xwiki");
        verify(this.context).setWikiId("physikexperimente");
        verify(physikDoc.clonedDoc).setHidden(true);
        assertEquals(2, physikDoc.clonedMembers.size());
        assertEquals("", physikDoc.clonedMembers.get(0).getStringValue("member"));
        assertEquals("XWiki.jmueller", physikDoc.clonedMembers.get(1).getStringValue("member"));
        verify(this.xwiki).saveDocument(eq(physikDoc.clonedDoc), anyString(), eq(true), eq(this.context));
    }

    @Test
    void syncGroupsIsIdempotentAndRemovesOnlyStaleLfsGroups() throws Exception
    {
        DocumentReference userRef = new DocumentReference("xwiki", "XWiki", "jmueller");
        DocumentReference matheGroupRef = new DocumentReference("xwiki", "XWiki", "lfs-mathe");
        DocumentReference englischGroupRef = new DocumentReference("xwiki", "XWiki", "lfs-englisch");
        DocumentReference adminGroupRef = new DocumentReference("xwiki", "XWiki", "XWikiAdminGroup");
        DocumentReference allGroupRef = new DocumentReference("xwiki", "XWiki", "XWikiAllGroup");

        // User is already in lfs-mathe -> should not be saved again
        FakeGroupDoc matheDoc = new FakeGroupDoc(matheGroupRef, "XWiki.jmueller");
        // User is still listed in lfs-englisch (alongside another teacher) -> should be removed
        FakeGroupDoc englischDoc = new FakeGroupDoc(englischGroupRef, "", "XWiki.otherteacher", "XWiki.jmueller");

        when(this.xwiki.getDocument(matheGroupRef, this.context)).thenReturn(matheDoc.doc);
        when(this.xwiki.getDocument(englischGroupRef, this.context)).thenReturn(englischDoc.doc);
        when(this.groupService.getAllGroupsReferencesForMember(userRef, 0, 0, this.context))
            .thenReturn(List.of(matheGroupRef, englischGroupRef, adminGroupRef, allGroupRef));

        this.synchronizer.syncGroups(userRef, Set.of("lfs-mathe"), "lfs-", this.context);

        // lfs-mathe untouched
        verify(this.xwiki, never()).saveDocument(eq(matheDoc.clonedDoc), anyString(), anyBoolean(), eq(this.context));
        // adminGroup & allGroup never even loaded for modification
        verify(this.xwiki, never()).getDocument(adminGroupRef, this.context);
        verify(this.xwiki, never()).getDocument(allGroupRef, this.context);

        // lfs-englisch updated: jmueller removed, otherteacher and placeholder kept
        verify(this.xwiki, times(1))
            .saveDocument(eq(englischDoc.clonedDoc), anyString(), eq(true), eq(this.context));
        assertEquals(2, englischDoc.clonedMembers.size());
        assertEquals("", englischDoc.clonedMembers.get(0).getStringValue("member"));
        assertEquals("XWiki.otherteacher", englischDoc.clonedMembers.get(1).getStringValue("member"));
    }

    private static class FakeGroupDoc
    {
        final XWikiDocument doc = mock(XWikiDocument.class);

        final XWikiDocument clonedDoc = mock(XWikiDocument.class);

        final List<BaseObject> originalMembers = new ArrayList<>();

        final List<BaseObject> clonedMembers = new ArrayList<>();

        FakeGroupDoc(DocumentReference ref, String... initialMembers) throws Exception
        {
            when(this.doc.getDocumentReference()).thenReturn(ref);
            when(this.clonedDoc.getDocumentReference()).thenReturn(ref);
            for (String member : initialMembers) {
                this.originalMembers.add(mockMemberObject(member));
                this.clonedMembers.add(mockMemberObject(member));
            }
            when(this.doc.getXObjects(MoodleGroupSynchronizer.GROUPCLASS_REFERENCE))
                .thenReturn(this.originalMembers);
            when(this.doc.clone()).thenReturn(this.clonedDoc);
            when(this.clonedDoc.getXObjects(MoodleGroupSynchronizer.GROUPCLASS_REFERENCE))
                .thenReturn(this.clonedMembers);
            when(this.clonedDoc.newXObject(eq(MoodleGroupSynchronizer.GROUPCLASS_REFERENCE), any()))
                .thenAnswer(invocation -> {
                    BaseObject obj = mockMemberObject(null);
                    this.clonedMembers.add(obj);
                    return obj;
                });
            when(this.clonedDoc.removeXObject(any(BaseObject.class)))
                .thenAnswer(invocation -> this.clonedMembers.remove(invocation.getArgument(0)));
        }

        private static BaseObject mockMemberObject(String initialValue)
        {
            BaseObject obj = mock(BaseObject.class);
            final String[] holder = new String[] { initialValue };
            when(obj.getStringValue("member")).thenAnswer(inv -> holder[0]);
            org.mockito.Mockito.doAnswer(inv -> {
                holder[0] = inv.getArgument(1);
                return null;
            }).when(obj).setStringValue(eq("member"), anyString());
            return obj;
        }
    }
}
