package com.thodstein.vaultcore.autofill

import org.json.JSONObject

/** Разбор WebAuthn requestJson из Android Credential Manager (get/create). */
object PasskeyRequestParser {
    data class GetOptions(
        val rpId: String,
        val challenge: String,
        val origin: String,
        val allowCredentialIds: List<String>,
    )

    data class CreateOptions(
        val rpId: String,
        val challenge: String,
        val origin: String,
        val username: String,
        val userHandle: String,
        val displayName: String,
    )

    private fun requestData(json: String): JSONObject {
        val root = JSONObject(json)
        return root.optJSONObject("requestData") ?: root
    }

    private fun originOf(
        root: JSONObject,
        data: JSONObject,
        rpId: String,
    ): String {
        val origin = data.optString("origin").ifEmpty { root.optString("origin") }
        return if (origin.isNotBlank()) origin else "https://$rpId"
    }

    fun parseGet(json: String): GetOptions {
        val root = JSONObject(json)
        val data = root.optJSONObject("requestData") ?: root
        val rpId = data.optString("rpId").ifEmpty { data.optJSONObject("rp")?.optString("id").orEmpty() }
        val challenge = data.optString("challenge")
        val ids = ArrayList<String>()
        data.optJSONArray("allowCredentials")?.let { arr ->
            for (i in 0 until arr.length()) {
                val item = arr.opt(i)
                val id =
                    when (item) {
                        is String -> item
                        is JSONObject -> item.optString("id")
                        else -> ""
                    }
                if (id.isNotBlank()) ids.add(id)
            }
        }
        return GetOptions(rpId, challenge, originOf(root, data, rpId), ids)
    }

    fun parseCreate(json: String): CreateOptions {
        val root = JSONObject(json)
        val data = root.optJSONObject("requestData") ?: root
        val rpObj = data.optJSONObject("rp")
        val rpId = data.optString("rpId").ifEmpty { rpObj?.optString("id").orEmpty() }
        val challenge = data.optString("challenge")
        val user = data.optJSONObject("user") ?: JSONObject()
        val userId = user.optString("id")
        val username = user.optString("name")
        val displayName = user.optString("displayName").ifEmpty { username }
        return CreateOptions(
            rpId = rpId,
            challenge = challenge,
            origin = originOf(root, data, rpId),
            username = username,
            userHandle = userId.ifEmpty { "user-$username" },
            displayName = displayName,
        )
    }
}
