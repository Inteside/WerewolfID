package com.wolfid

/** 狼人杀角色身份字典。roleId -> 角色名。 */
object RoleDb {
    val IDENTITY: Map<Int, String> = mapOf(
        1 to "村民",
        2 to "狼人",
        3 to "女巫",
        4 to "预言家",
        5 to "猎人",
        6 to "守卫",
        7 to "白痴",
        8 to "丘比特",
        9 to "白狼王",
        10 to "锈剑骑士",
        11 to "狼美人",
        12 to "企鹅",
        13 to "大公鸡",
        14 to "熊",
        15 to "绵羊",
        16 to "乌鸦",
        17 to "狐狸",
        18 to "通灵师",
        19 to "魔术师"
    )

    fun name(roleId: Int): String = IDENTITY[roleId] ?: "未知($roleId)"

    /** 好人阵营（非狼人）。狼人=2, 白狼王=9, 狼美人=11。 */
    fun isWolf(roleId: Int): Boolean = roleId == 2 || roleId == 9 || roleId == 11

    fun camp(roleId: Int): String = when {
        isWolf(roleId) -> "狼人阵营"
        roleId == 8 -> "第三方"   // 丘比特
        else -> "好人阵营"
    }
}
