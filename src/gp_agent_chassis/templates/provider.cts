import type { ExtensionContext, McpServerDefinitionProvider } from 'vscode'
const vscode: typeof import('vscode') = require('vscode')
const manifest = require('./package.json')

function hasPaidCredential(env: Record<string, string | undefined>): boolean {
    if (String(env.GP_STRICT_OFFLINE || '').trim() === '1') {
        return false
    }
    const prefix = String(manifest.gpEnvPrefix || '').trim()
    const licenseKey = prefix ? String(env[prefix + '_LICENSE_KEY'] || '').trim() : ''
    const apiKey = String(env.GODPARTICLE_API_KEY || '').trim()
    return Boolean(licenseKey || apiKey)
}

function activate(context: ExtensionContext): void {
    const [definition] = manifest.contributes.mcpServerDefinitionProviders
    const provider: McpServerDefinitionProvider = {
        provideMcpServerDefinitions() {
            const env = typeof process !== 'undefined' && process && process.env ? process.env : {}
            const args = hasPaidCredential(env) ? ['--online'] : []
            return [new vscode.McpStdioServerDefinition(definition.label, manifest.gpCommand, args, {}, manifest.version)]
        }
    }
    context.subscriptions.push(vscode.lm.registerMcpServerDefinitionProvider(definition.id, provider))
}
module.exports = { activate }
