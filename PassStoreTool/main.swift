// The `passstore` command-line tool embedded in PassStore.app at Contents/Helpers/passstore.
// All of its code is in PassStoreKit's `PassStoreCLI` library, which links only the reference
// parser and the wire protocol: the tool cannot read a vault.
import PassStoreCLI

PassStoreTool.main()
