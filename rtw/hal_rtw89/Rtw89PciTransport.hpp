/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#ifndef Rtw89PciTransport_hpp
#define Rtw89PciTransport_hpp

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOInterruptEventSource.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <libkern/c++/OSObject.h>

struct pci_dev;
struct device;

// Intrusive ownership transfer; no allocation is needed during error teardown.
// Producer is the serialized native owner; callback runs after compat shutdown.
struct Rtw89DeferredRelease {
    Rtw89DeferredRelease *next;
    void (*release)(Rtw89DeferredRelease *);
};

/*
 * IOKit transport used by the Linux-derived rtw89 PCI core.  The driver is
 * single-device, like the existing Intel HALs, so the C compatibility hooks
 * are installed for this object's lifetime.
 */
class Rtw89PciTransport final : public OSObject {
    OSDeclareDefaultStructors(Rtw89PciTransport)

public:
    static Rtw89PciTransport *withDevice(IOPCIDevice *device,
                                         IOWorkLoop *workLoop);
    bool initWithDevice(IOPCIDevice *device, IOWorkLoop *workLoop);
    void free() override;

    // Store attach diagnostics on the PCI device, which survives failed attach.
    void recordAttachStage(const char *stage) {
        pciDevice->setProperty("RTWTransportStage", stage);
    }
    static void recordPCIProbeStage(const char *stage, int result) {
        if (!active || !active->pciDevice) return;
        active->pciDevice->setProperty("RTWPCIProbeStage", stage);
        active->pciDevice->setProperty("RTWPCIProbeStageCode",
            static_cast<unsigned long long>(result), 32);
    }
    static void recordChipStage(const char *stage) {
        if (active && active->pciDevice)
            active->pciDevice->setProperty("RTWChipStage", stage);
    }
    static void recordPollFailure(unsigned reg, unsigned value,
                                  unsigned mask, unsigned expected) {
        if (!active || !active->pciDevice) return;
        active->pciDevice->setProperty("RTWPollRegister", reg, 32);
        active->pciDevice->setProperty("RTWPollValue", value, 32);
        active->pciDevice->setProperty("RTWPollMask", mask, 32);
        active->pciDevice->setProperty("RTWPollExpected", expected, 32);
    }
    void recordProbeResult(int result) {
        pciDevice->setProperty("RTWPCIProbeResult", static_cast<unsigned long long>(result), 32);
    }
    struct pci_dev *linuxDevice() const { return compatDevice; }
    volatile void *mmioBase() const { return mmioBaseAddress; }

    void enableInterrupts();
    void disableInterrupts();
    void drainPendingFree();
    void deferRelease(Rtw89DeferredRelease *entry) {
        entry->next = deferredReleases;
        deferredReleases = entry;
    }
    UInt64 getInterruptCount() const { return interruptCount; }

private:
    static constexpr size_t kDmaBucketCount = 64;
    static constexpr size_t kBounceBufferSize = 4096;
    static constexpr size_t kPreallocatedBounceCount = 256;
    static constexpr size_t kMaxBouncePoolCount = 512;

    Rtw89DeferredRelease *deferredReleases {nullptr};
    struct DMAEntry {
        IOBufferMemoryDescriptor *descriptor;
        void *virtualAddress;
        IOPhysicalAddress physicalAddress;
        size_t capacity;
        size_t size;
        void *originalAddress;
        bool pooled;
        DMAEntry *next;
    };

    static void interruptOccurred(OSObject *owner,
                                  IOInterruptEventSource *source, int count);

public: /* C compatibility operation tables */
    static int readConfigByte(struct pci_dev *, int, unsigned char *);
    static int readConfigWord(struct pci_dev *, int, unsigned short *);
    static int readConfigDword(struct pci_dev *, int, unsigned int *);
    static int writeConfigByte(struct pci_dev *, int, unsigned char);
    static int writeConfigWord(struct pci_dev *, int, unsigned short);
    static int writeConfigDword(struct pci_dev *, int, unsigned int);
    static void *mapBAR(struct pci_dev *, int, size_t);
    static void unmapBAR(struct pci_dev *, void *);
    static int enableMSI(struct pci_dev *);
    static void disableMSI(struct pci_dev *);
    static int findCapability(struct pci_dev *, int);

    static void *allocateCoherent(struct device *, size_t,
                                  unsigned long *, unsigned int);
    static void freeCoherent(struct device *, size_t, void *,
                             unsigned long);
    static unsigned long mapSingle(struct device *, void *, size_t, int);
    static void unmapSingle(struct device *, unsigned long, size_t, int);
    static void syncSingleForCPU(struct device *, unsigned long,
                                 size_t, int);
    static void syncSingleForDevice(struct device *, unsigned long,
                                    size_t, int);

private:

    static size_t dmaBucketIndex(IOPhysicalAddress address) {
        return static_cast<size_t>(((address >> 12) ^ (address >> 18)) &
                                   (kDmaBucketCount - 1));
    }
    DMAEntry *createDMAEntry(size_t capacity, bool pooled);
    void initBouncePool();
    void *allocateDMA(size_t size, IOPhysicalAddress *physicalAddress);
    IOPhysicalAddress allocateStreamingDMA(size_t size, void *original,
                                           int direction);
    void freeDMAByVirtual(void *virtualAddress);
    void freeDMAByPhysical(IOPhysicalAddress physicalAddress);
    void setDMAOriginal(IOPhysicalAddress physicalAddress, void *original);
    void syncDMAForCPU(IOPhysicalAddress physicalAddress, size_t size);
    void syncDMAForDevice(IOPhysicalAddress physicalAddress, size_t size);
    void releaseDMAEntry(DMAEntry *entry);
    void teardown();

    static Rtw89PciTransport *active;

    IOPCIDevice *pciDevice {nullptr};
    IOWorkLoop *workLoop {nullptr};
    IOMemoryMap *mmioMap {nullptr};
    volatile void *mmioBaseAddress {nullptr};
    IOInterruptEventSource *interruptSource {nullptr};
    bool interruptsEnabled {false};
    volatile UInt64 interruptCount {0};
    struct pci_dev *compatDevice {nullptr};

    IOSimpleLock *dmaLock {nullptr};
    IOSimpleLock *pendingLock {nullptr};
    DMAEntry *dmaBuckets[kDmaBucketCount] {};
    DMAEntry *bouncePool {nullptr};
    size_t bouncePoolCount {0};
    DMAEntry *pendingEntries {nullptr};
};

#endif /* Rtw89PciTransport_hpp */
