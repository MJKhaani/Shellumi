package org.shellumi.android

import org.junit.Assert.*
import org.junit.Test
import java.util.UUID

class InventoryTest {
    private fun id() = UUID.randomUUID().toString()
    @Test fun hierarchyAndOverride() {
        val identity = id()
        val root = HostGroup(name = "Company", sshIdentityId = identity)
        val sub = HostGroup(name = "Linux", parentId = root.id)
        val host = Host(name = "Server", target = "dev@127.0.0.1:22", pin = "", groupId = sub.id)
        val inventory = Inventory(listOf(host), listOf(root, sub)).validated()
        assertEquals("Company / Linux", inventory.groupPath(sub.id))
        assertEquals(identity, inventory.inheritedIdentity(host))
        assertNull(inventory.inheritedIdentity(host.copy(disableInheritedIdentity = true)))
        val override = id()
        assertEquals(override, inventory.inheritedIdentity(host.copy(identityId = override)))
        assertEquals(setOf(root.id, sub.id), inventory.descendants(root.id))
        try { inventory.putGroup(root.copy(parentId = sub.id)); fail("Cycle accepted") } catch (_: IllegalArgumentException) {}
        try { inventory.putGroup(HostGroup(name = "linux", parentId = root.id)); fail("Duplicate accepted") } catch (_: IllegalArgumentException) {}
        try { inventory.removeGroup(sub.id); fail("Nonempty group removed") } catch (_: IllegalArgumentException) {}
    }
    @Test fun migrationPreservesFlatLabelsAndStableIds() {
        val hosts = listOf(Host(name = "A", target = "a@localhost:22", pin = "", group = "Lab / Linux"),
            Host(name = "B", target = "b@localhost:22", pin = "", group = "lab / linux"))
        val first = Inventory.migrateLegacy(hosts)
        assertEquals(first, Inventory.migrateLegacy(hosts))
        assertEquals(1, first.groups.size)
        assertEquals("Lab / Linux", first.groups.single().name)
        assertNull(first.groups.single().parentId)
        assertTrue(first.hosts.all { it.groupId == first.groups.single().id && it.group.isEmpty() })
    }
}
