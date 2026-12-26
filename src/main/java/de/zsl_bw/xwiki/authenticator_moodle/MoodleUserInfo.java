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

import java.util.Objects;
import java.util.Set;

/**
 * Result of a successful authentication against Moodle, including optional profile and course enrollment metadata.
 */
public final class MoodleUserInfo
{
    private final int userId;

    private final String username;

    private final String firstName;

    private final String lastName;

    private final Set<String> courseIdNumbers;

    /**
     * @param userId Moodle internal user ID, or {@code -1} if site info retrieval failed
     * @param username Username used to authenticate
     * @param firstName User's first name from Moodle (trimmed, or {@code null} if blank/unavailable)
     * @param lastName User's last name from Moodle (trimmed, or {@code null} if blank/unavailable)
     * @param courseIdNumbers Enrolled Moodle course {@code idnumber}s matching the configured prefix, or {@code null}
     *                        if course retrieval failed transiently (in which case group memberships must not be wiped)
     */
    public MoodleUserInfo(int userId, String username, String firstName, String lastName, Set<String> courseIdNumbers)
    {
        this.userId = userId;
        this.username = username;
        this.firstName = firstName;
        this.lastName = lastName;
        this.courseIdNumbers = courseIdNumbers;
    }

    public int userId()
    {
        return this.userId;
    }

    public String username()
    {
        return this.username;
    }

    public String firstName()
    {
        return this.firstName;
    }

    public String lastName()
    {
        return this.lastName;
    }

    public Set<String> courseIdNumbers()
    {
        return this.courseIdNumbers;
    }

    @Override
    public boolean equals(Object o)
    {
        if (this == o) {
            return true;
        }
        if (!(o instanceof MoodleUserInfo)) {
            return false;
        }
        MoodleUserInfo that = (MoodleUserInfo) o;
        return this.userId == that.userId
            && Objects.equals(this.username, that.username)
            && Objects.equals(this.firstName, that.firstName)
            && Objects.equals(this.lastName, that.lastName)
            && Objects.equals(this.courseIdNumbers, that.courseIdNumbers);
    }

    @Override
    public int hashCode()
    {
        return Objects.hash(this.userId, this.username, this.firstName, this.lastName, this.courseIdNumbers);
    }

    @Override
    public String toString()
    {
        return "MoodleUserInfo{userId=" + this.userId
            + ", username='" + this.username + '\''
            + ", firstName='" + this.firstName + '\''
            + ", lastName='" + this.lastName + '\''
            + ", courseIdNumbers=" + this.courseIdNumbers + '}';
    }
}
