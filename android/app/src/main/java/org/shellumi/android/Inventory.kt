package org.shellumi.android

import java.util.UUID

internal data class HostGroup(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val parentId: String? = null,
    val sshIdentityId: String? = null
)

internal data class Inventory(val hosts: List<Host> = emptyList(), val groups: List<HostGroup> = emptyList()) {
    fun groupPath(id: String?): String {
        val byId = groups.associateBy { it.id }
        val names = mutableListOf<String>()
        val seen = mutableSetOf<String>()
        var cursor = id
        while (cursor != null && seen.add(cursor)) {
            val group = byId[cursor] ?: break
            names.add(group.name)
            cursor = group.parentId
        }
        return names.asReversed().joinToString(" / ")
    }

    /** Explicit host choice wins, then nearest ancestor with an SSH identity. No password fallback on stale references. */
    fun inheritedIdentity(host: Host): String? {
        host.identityId?.let { return it }
        if (host.disableInheritedIdentity) return null
        val byId = groups.associateBy { it.id }
        val seen = mutableSetOf<String>()
        var cursor = host.groupId
        while (cursor != null && seen.add(cursor)) {
            val group = byId[cursor] ?: break
            group.sshIdentityId?.let { return it }
            cursor = group.parentId
        }
        return null
    }

    fun descendants(id: String): Set<String> {
        val result = mutableSetOf(id)
        do {
            val before = result.size
            groups.filter { it.parentId in result }.forEach { result.add(it.id) }
        } while (result.size != before)
        return result
    }

    fun putGroup(group: HostGroup): Inventory = copy(groups = groups.filterNot { it.id == group.id } + group).validated()
    fun removeGroup(id: String): Inventory {
        require(groups.any { it.id == id })
        require(groups.none { it.parentId == id } && hosts.none { it.groupId == id }) {
            "Move hosts and subgroups before deleting this group"
        }
        return copy(groups = groups.filterNot { it.id == id }).validated()
    }

    fun validated(): Inventory {
        require(hosts.size <= 1000 && groups.size <= 256)
        val byId = groups.associateBy { it.id }
        require(byId.size == groups.size && hosts.map { it.id }.toSet().size == hosts.size)
        val siblingNames = mutableSetOf<Pair<String?, String>>()
        for (group in groups) {
            require(validId(group.id) && validName(group.name))
            require(group.parentId == null || group.parentId in byId)
            require(group.sshIdentityId == null || validId(group.sshIdentityId))
            require(siblingNames.add(group.parentId to group.name.lowercase(java.util.Locale.ROOT))) { "Duplicate group name" }
            val seen = mutableSetOf<String>()
            var cursor: String? = group.id
            while (cursor != null) {
                require(seen.add(cursor) && seen.size <= 16) { "Group cycle or excessive nesting" }
                cursor = byId[cursor]?.parentId
            }
        }
        hosts.forEach { host ->
            require(validId(host.id) && validName(host.name))
            require(host.target.isNotBlank() && host.target.length <= 1024 && host.target.none { it.isISOControl() })
            require(host.pin.isEmpty() || Regex("SHA256:[A-Za-z0-9+/]{43}").matches(host.pin))
            require(host.groupId == null || host.groupId in byId)
            require(host.identityId == null || validId(host.identityId))
            require(!host.disableInheritedIdentity || host.identityId == null)
        }
        return this
    }

    companion object {
        fun validId(id: String): Boolean = try { UUID.fromString(id).toString() == id } catch (_: IllegalArgumentException) { false }
        fun validName(name: String): Boolean = name.isNotBlank() && name.length <= 128 &&
            name == name.trim() && name.none { it.isISOControl() || it in '\u202a'..'\u202e' || it in '\u2066'..'\u2069' }

        /** Old flat labels are migrated exactly (slashes remain literal). No legacy credentials invented. */
        fun migrateLegacy(hosts: List<Host>): Inventory {
            val groups = linkedMapOf<String, HostGroup>()
            val migrated = hosts.map { host ->
                val label = host.group.trim()
                val id = if (label.isEmpty()) null else {
                    val key = label.lowercase(java.util.Locale.ROOT)
                    groups.getOrPut(key) {
                        HostGroup(id = UUID.nameUUIDFromBytes(("shellumi-legacy-group:" + key).toByteArray(Charsets.UTF_8)).toString(), name = label)
                    }.id
                }
                host.copy(group = "", groupId = id)
            }
            return Inventory(migrated, groups.values.toList()).validated()
        }
    }
}
