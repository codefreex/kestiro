// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
// Starts the local `kestiro lsp` process. Never contacts Kestiro Cloud.

package io.kestiro.jetbrains

import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.platform.lsp.api.LspServerSupportProvider
import com.intellij.platform.lsp.api.ProjectWideLspServerDescriptor

class KestiroLspServerSupportProvider : LspServerSupportProvider {
    override fun fileOpened(
        project: Project,
        file: VirtualFile,
        serverStarter: LspServerSupportProvider.LspServerStarter,
    ) {
        if (file.isDirectory) return
        serverStarter.ensureServerStarted(KestiroLspServerDescriptor(project))
    }
}

private class KestiroLspServerDescriptor(project: Project) : ProjectWideLspServerDescriptor(project, "Kestiro") {
    override fun isSupportedFile(file: VirtualFile): Boolean = !file.isDirectory

    override fun createCommandLine(): com.intellij.execution.configurations.GeneralCommandLine {
        val path = System.getenv("KESTIRO_PATH")?.takeIf { it.isNotBlank() } ?: "kestiro"
        return com.intellij.execution.configurations.GeneralCommandLine(path, "lsp")
    }
}
