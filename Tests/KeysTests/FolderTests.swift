import Testing
@testable import Keys

@Suite("Folders of accesses")
struct FolderTests {
    @Test("Accesses in no folder come first, then folders by name")
    func listing() {
        #expect(Foldered().layout == "a d | Ads: | Prod: b c")
    }

    @Test("An access goes in a folder, to another and out of any")
    func putting() {
        var shop = Foldered()
        shop.project.putCredential(shop.access("a"), in: shop.ads)
        shop.project.putCredential(shop.access("b"), in: shop.ads)
        #expect(shop.layout == "d | Ads: a b | Prod: c")
        shop.project.putCredential(shop.access("b"), in: nil)
        #expect(shop.layout == "b d | Ads: a | Prod: c")
    }

    @Test("Nothing changes for a folder or an access that isn't in the project")
    func puttingNowhere() {
        var shop = Foldered()
        let stranger = Foldered()
        let elsewhere = shop.project.putCredential(shop.access("a"), in: stranger.prod)
        let foreign = shop.project.putCredential(stranger.access("a"), in: shop.prod)
        #expect(!elsewhere && !foreign)
        #expect(shop.layout == "a d | Ads: | Prod: b c")
    }

    @Test("Names are trimmed, and a blank one neither creates nor renames")
    func names() {
        var shop = Foldered()
        shop.project.renameFolder(shop.prod, to: "  Live ")
        shop.project.renameFolder(shop.ads, to: "  ")
        let blank = shop.project.addFolder(named: " \n")
        #expect(blank == nil)
        #expect(shop.layout == "a d | Ads: | Live: b c")
    }

    @Test("Deleting a folder keeps its accesses, and undoing puts them back in it") @MainActor
    func deleting() {
        let result = folderDeletedAndPutBack()
        #expect(result.deleted == "a b c d | Ads:")
        #expect(result.back == "a d | Ads: | Prod: b c")
    }

    @Test("Undoing leaves alone what changed since") @MainActor
    func undoingLater() {
        let result = folderDeletedAndPutBack { shop in
            shop.project.putCredential(shop.access("b"), in: shop.ads)
            shop.project.credentials.removeAll { $0.title == "c" }
        }
        #expect(result.back == "a d | Ads: b | Prod:")
    }
}

@Suite("Folders in the vault")
struct FolderVaultTests {
    @Test("Folders are saved with the project")
    func saving() {
        #expect(foldersAfterSaving())
    }

    @Test("A vault from before folders opens with every access, in no folder")
    func older() {
        let read = vaultFromBeforeFolders()
        #expect(read.layout == "a b")
        #expect(read.nothingLost)
    }

    @Test("An access whose folder doesn't exist is shown in none, never hidden")
    func dangling() {
        #expect(accessesInFoldersThatAreNot() == "a b | Prod: c")
    }

    @Test("Moved or copied to another project, an access leaves its folder")
    func leaving() {
        #expect(folderedAccessLeaves(copying: false) == ["a d | Ads: | Prod: c", "b", "1 in folders"])
        #expect(folderedAccessLeaves(copying: true) == ["a d | Ads: | Prod: b c", "b", "2 in folders"])
    }

    @Test("Merging keeps a moved access in the folder it was moved to")
    func merging() {
        #expect(mergedFolders() == ["a d | Ads: | Prod: c", " | Hosting: b", "newer"])
    }

    @Test("A folder's name finds its accesses")
    func searching() {
        let prod = foundByFolder("prod")
        #expect(prod.list == ["b", "c"])
        #expect(prod.menuBar == ["b@Prod", "c@Prod"])
        #expect(prod.sidebar == #"accessFolder("Prod")"#)
        #expect(foundByFolder("prod c").list == ["c"])
    }
}
