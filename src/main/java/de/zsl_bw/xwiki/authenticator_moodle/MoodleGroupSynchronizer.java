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
import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.LocalDocumentReference;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Synchronizes global XWiki groups (e.g. {@code xwiki:XWiki.lfs-mathe}) in the main wiki based on Moodle course
 * enrollments.
 */
public class MoodleGroupSynchronizer
{
    public static final LocalDocumentReference GROUPCLASS_REFERENCE =
        new LocalDocumentReference(XWiki.SYSTEM_SPACE, "XWikiGroups");

    public static final String MEMBER_FIELD = "member";

    private static final Pattern SAFE_GROUP_NAME_PATTERN = Pattern.compile("[a-z0-9_-]+");

    private static final Logger LOGGER = LoggerFactory.getLogger(MoodleGroupSynchronizer.class);

    /**
     * Ensures the given global user is a member of all global {@code XWiki.<courseId>} groups in {@code enrolledGroups}
     * and removed from any other global {@code XWiki.<groupPrefix>*} groups they are no longer enrolled in.
     *
     * @param userRef reference to the global user document in the main wiki (e.g. {@code xwiki:XWiki.jdoe})
     * @param enrolledCourseIds enrolled Moodle course {@code idnumber}s matching {@code groupPrefix}
     * @param groupPrefix managed group prefix (e.g. {@code "lfs-"})
     * @param context current XWiki context
     */
    public void syncGroups(DocumentReference userRef, Set<String> enrolledCourseIds, String groupPrefix,
        XWikiContext context) throws XWikiException
    {
        if (userRef == null || enrolledCourseIds == null || StringUtils.isBlank(groupPrefix) || context == null) {
            return;
        }

        String mainWiki = userRef.getWikiReference().getName();
        String normalizedPrefix = groupPrefix.toLowerCase(Locale.ROOT);
        Set<String> desiredGroups = new LinkedHashSet<>();
        for (String courseId : enrolledCourseIds) {
            if (courseId == null) {
                continue;
            }
            String normalized = courseId.trim().toLowerCase(Locale.ROOT);
            if (normalized.startsWith(normalizedPrefix)
                && normalized.length() > normalizedPrefix.length()
                && SAFE_GROUP_NAME_PATTERN.matcher(normalized).matches()) {
                desiredGroups.add(normalized);
            }
        }

        String originalWikiId = context.getWikiId();
        synchronized (this) {
            try {
                context.setWikiId(mainWiki);
                for (String groupName : desiredGroups) {
                    DocumentReference groupRef = new DocumentReference(mainWiki, XWiki.SYSTEM_SPACE, groupName);
                    ensureUserInGroup(userRef, groupRef, context);
                }
                removeUserFromStaleGroups(userRef, desiredGroups, normalizedPrefix, context);
            } finally {
                context.setWikiId(originalWikiId);
            }
        }
    }

    private void ensureUserInGroup(DocumentReference userRef, DocumentReference groupRef, XWikiContext context)
        throws XWikiException
    {
        XWiki xwiki = context.getWiki();
        XWikiDocument groupDoc = xwiki.getDocument(groupRef, context);
        String mainWiki = userRef.getWikiReference().getName();

        List<BaseObject> existingObjects = groupDoc.getXObjects(GROUPCLASS_REFERENCE);
        if (existingObjects != null) {
            for (BaseObject obj : existingObjects) {
                if (obj != null && matchesUser(obj.getStringValue(MEMBER_FIELD), userRef, mainWiki)) {
                    return;
                }
            }
        }

        XWikiDocument clonedDoc = groupDoc.clone();
        clonedDoc.setHidden(true);
        if (clonedDoc.getCreatorReference() == null) {
            clonedDoc.setCreatorReference(userRef);
        }
        if (clonedDoc.getAuthorReference() == null) {
            clonedDoc.setAuthorReference(userRef);
        }

        // XWIKI-6275: Keep an empty XWikiGroups object so XWiki still recognizes the page as a group when empty.
        List<BaseObject> clonedObjects = clonedDoc.getXObjects(GROUPCLASS_REFERENCE);
        if (clonedObjects == null || clonedObjects.stream().noneMatch(Objects::nonNull)) {
            BaseObject emptyObj = clonedDoc.newXObject(GROUPCLASS_REFERENCE, context);
            emptyObj.setStringValue(MEMBER_FIELD, "");
        }

        String canonicalMember = XWiki.SYSTEM_SPACE + "." + userRef.getName();
        BaseObject memberObj = clonedDoc.newXObject(GROUPCLASS_REFERENCE, context);
        memberObj.setStringValue(MEMBER_FIELD, canonicalMember);

        LOGGER.info("Adding user [{}] to global group [{}]", canonicalMember, groupRef);
        xwiki.saveDocument(clonedDoc, "Add member [" + canonicalMember + "] from Moodle course enrollment", true,
            context);
    }

    private void removeUserFromStaleGroups(DocumentReference userRef, Set<String> desiredGroups,
        String normalizedPrefix, XWikiContext context) throws XWikiException
    {
        XWiki xwiki = context.getWiki();
        Collection<DocumentReference> currentGroups =
            xwiki.getGroupService(context).getAllGroupsReferencesForMember(userRef, 0, 0, context);
        if (currentGroups == null || currentGroups.isEmpty()) {
            return;
        }

        String mainWiki = userRef.getWikiReference().getName();
        String canonicalMember = XWiki.SYSTEM_SPACE + "." + userRef.getName();

        for (DocumentReference groupRef : currentGroups) {
            if (groupRef == null
                || !mainWiki.equals(groupRef.getWikiReference().getName())
                || !XWiki.SYSTEM_SPACE.equals(groupRef.getLastSpaceReference().getName())) {
                continue;
            }

            String groupName = groupRef.getName();
            String normalizedGroupName = groupName.toLowerCase(Locale.ROOT);
            if (!normalizedGroupName.startsWith(normalizedPrefix) || desiredGroups.contains(normalizedGroupName)) {
                continue;
            }

            XWikiDocument groupDoc = xwiki.getDocument(groupRef, context);
            List<BaseObject> objects = groupDoc.getXObjects(GROUPCLASS_REFERENCE);
            if (objects == null || objects.isEmpty()) {
                continue;
            }

            XWikiDocument clonedDoc = groupDoc.clone();
            List<BaseObject> clonedObjects = clonedDoc.getXObjects(GROUPCLASS_REFERENCE);
            boolean removed = false;
            if (clonedObjects != null) {
                for (BaseObject obj : new ArrayList<>(clonedObjects)) {
                    if (obj != null && matchesUser(obj.getStringValue(MEMBER_FIELD), userRef, mainWiki)) {
                        removed |= clonedDoc.removeXObject(obj);
                    }
                }
            }

            if (removed) {
                List<BaseObject> remaining = clonedDoc.getXObjects(GROUPCLASS_REFERENCE);
                if (remaining == null || remaining.stream().noneMatch(Objects::nonNull)) {
                    BaseObject emptyObj = clonedDoc.newXObject(GROUPCLASS_REFERENCE, context);
                    emptyObj.setStringValue(MEMBER_FIELD, "");
                }
                LOGGER.info("Removing user [{}] from global group [{}]", canonicalMember, groupRef);
                xwiki.saveDocument(clonedDoc,
                    "Remove member [" + canonicalMember + "] (no longer enrolled in Moodle)", true, context);
            }
        }
    }

    static boolean matchesUser(String memberValue, DocumentReference userRef, String mainWiki)
    {
        if (StringUtils.isBlank(memberValue)) {
            return false;
        }
        String trimmed = memberValue.trim();
        String userName = userRef.getName();
        String localRef = XWiki.SYSTEM_SPACE + "." + userName;
        String fullRef = mainWiki + ":" + localRef;
        return trimmed.equals(localRef) || trimmed.equals(fullRef) || trimmed.equals(userName);
    }
}
