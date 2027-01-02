# Couverture des appels système

Généré par `tools/syscall-gen` (`cargo xtask syscall-gen`) : ne pas modifier.

Les services viennent de ReactOS 0.4.16 (commit `51bfc7037359`), variante i386 de publication. Un service est
implémenté quand le dispatcher (`kernel/ntoskrnl/src/sys/mod.rs`) lui connaît un handler ; les autres
rendent `STATUS_NOT_IMPLEMENTED`.

| Table | Implémentés | Services |
|---|---:|---:|
| ntoskrnl | 144 | 296 |
| win32k | 256 | 737 |

## ntoskrnl

| Numéro | Service | Arguments | Implémenté |
|---|---|---:|:---:|
| `0x0000` | `NtAcceptConnectPort` | 6 | ✅ |
| `0x0001` | `NtAccessCheck` | 8 | ✅ |
| `0x0002` | `NtAccessCheckAndAuditAlarm` | 11 |  |
| `0x0003` | `NtAccessCheckByType` | 11 |  |
| `0x0004` | `NtAccessCheckByTypeAndAuditAlarm` | 16 |  |
| `0x0005` | `NtAccessCheckByTypeResultList` | 11 |  |
| `0x0006` | `NtAccessCheckByTypeResultListAndAuditAlarm` | 16 |  |
| `0x0007` | `NtAccessCheckByTypeResultListAndAuditAlarmByHandle` | 17 |  |
| `0x0008` | `NtAddAtom` | 3 | ✅ |
| `0x0009` | `NtAddBootEntry` | 2 |  |
| `0x000a` | `NtAddDriverEntry` | 2 |  |
| `0x000b` | `NtAdjustGroupsToken` | 6 |  |
| `0x000c` | `NtAdjustPrivilegesToken` | 6 | ✅ |
| `0x000d` | `NtAlertResumeThread` | 2 |  |
| `0x000e` | `NtAlertThread` | 1 |  |
| `0x000f` | `NtAllocateLocallyUniqueId` | 1 | ✅ |
| `0x0010` | `NtAllocateUserPhysicalPages` | 3 |  |
| `0x0011` | `NtAllocateUuids` | 4 |  |
| `0x0012` | `NtAllocateVirtualMemory` | 6 | ✅ |
| `0x0013` | `NtApphelpCacheControl` | 2 |  |
| `0x0014` | `NtAreMappedFilesTheSame` | 2 |  |
| `0x0015` | `NtAssignProcessToJobObject` | 2 |  |
| `0x0016` | `NtCallbackReturn` | 3 | ✅ |
| `0x0017` | `NtCancelDeviceWakeupRequest` | 1 |  |
| `0x0018` | `NtCancelIoFile` | 2 | ✅ |
| `0x0019` | `NtCancelTimer` | 2 | ✅ |
| `0x001a` | `NtClearEvent` | 1 | ✅ |
| `0x001b` | `NtClose` | 1 | ✅ |
| `0x001c` | `NtCloseObjectAuditAlarm` | 3 |  |
| `0x001d` | `NtCompactKeys` | 2 |  |
| `0x001e` | `NtCompareTokens` | 3 |  |
| `0x001f` | `NtCompleteConnectPort` | 1 | ✅ |
| `0x0020` | `NtCompressKey` | 1 |  |
| `0x0021` | `NtConnectPort` | 8 | ✅ |
| `0x0022` | `NtContinue` | 2 | ✅ |
| `0x0023` | `NtCreateDebugObject` | 4 |  |
| `0x0024` | `NtCreateDirectoryObject` | 3 | ✅ |
| `0x0025` | `NtCreateEvent` | 5 | ✅ |
| `0x0026` | `NtCreateEventPair` | 3 |  |
| `0x0027` | `NtCreateFile` | 11 | ✅ |
| `0x0028` | `NtCreateIoCompletion` | 4 | ✅ |
| `0x0029` | `NtCreateJobObject` | 3 |  |
| `0x002a` | `NtCreateJobSet` | 3 |  |
| `0x002b` | `NtCreateKey` | 7 | ✅ |
| `0x002c` | `NtCreateMailslotFile` | 8 |  |
| `0x002d` | `NtCreateMutant` | 4 | ✅ |
| `0x002e` | `NtCreateNamedPipeFile` | 14 | ✅ |
| `0x002f` | `NtCreatePagingFile` | 4 |  |
| `0x0030` | `NtCreatePort` | 5 | ✅ |
| `0x0031` | `NtCreateProcess` | 8 | ✅ |
| `0x0032` | `NtCreateProcessEx` | 9 | ✅ |
| `0x0033` | `NtCreateProfile` | 9 |  |
| `0x0034` | `NtCreateSection` | 7 | ✅ |
| `0x0035` | `NtCreateSemaphore` | 5 | ✅ |
| `0x0036` | `NtCreateSymbolicLinkObject` | 4 | ✅ |
| `0x0037` | `NtCreateThread` | 8 | ✅ |
| `0x0038` | `NtCreateTimer` | 4 | ✅ |
| `0x0039` | `NtCreateToken` | 13 | ✅ |
| `0x003a` | `NtCreateWaitablePort` | 5 |  |
| `0x003b` | `NtDebugActiveProcess` | 2 |  |
| `0x003c` | `NtDebugContinue` | 3 |  |
| `0x003d` | `NtDelayExecution` | 2 | ✅ |
| `0x003e` | `NtDeleteAtom` | 1 | ✅ |
| `0x003f` | `NtDeleteBootEntry` | 1 |  |
| `0x0040` | `NtDeleteDriverEntry` | 1 |  |
| `0x0041` | `NtDeleteFile` | 1 |  |
| `0x0042` | `NtDeleteKey` | 1 | ✅ |
| `0x0043` | `NtDeleteObjectAuditAlarm` | 3 |  |
| `0x0044` | `NtDeleteValueKey` | 2 | ✅ |
| `0x0045` | `NtDeviceIoControlFile` | 10 | ✅ |
| `0x0046` | `NtDisplayString` | 1 |  |
| `0x0047` | `NtDuplicateObject` | 7 | ✅ |
| `0x0048` | `NtDuplicateToken` | 6 | ✅ |
| `0x0049` | `NtEnumerateBootEntries` | 2 |  |
| `0x004a` | `NtEnumerateDriverEntries` | 2 |  |
| `0x004b` | `NtEnumerateKey` | 6 | ✅ |
| `0x004c` | `NtEnumerateSystemEnvironmentValuesEx` | 3 |  |
| `0x004d` | `NtEnumerateValueKey` | 6 | ✅ |
| `0x004e` | `NtExtendSection` | 2 |  |
| `0x004f` | `NtFilterToken` | 6 |  |
| `0x0050` | `NtFindAtom` | 3 | ✅ |
| `0x0051` | `NtFlushBuffersFile` | 2 | ✅ |
| `0x0052` | `NtFlushInstructionCache` | 3 | ✅ |
| `0x0053` | `NtFlushKey` | 1 | ✅ |
| `0x0054` | `NtFlushVirtualMemory` | 4 |  |
| `0x0055` | `NtFlushWriteBuffer` | 0 |  |
| `0x0056` | `NtFreeUserPhysicalPages` | 3 |  |
| `0x0057` | `NtFreeVirtualMemory` | 4 | ✅ |
| `0x0058` | `NtFsControlFile` | 10 | ✅ |
| `0x0059` | `NtGetContextThread` | 2 |  |
| `0x005a` | `NtGetDevicePowerState` | 2 |  |
| `0x005b` | `NtGetPlugPlayEvent` | 4 |  |
| `0x005c` | `NtGetWriteWatch` | 7 |  |
| `0x005d` | `NtImpersonateAnonymousToken` | 1 |  |
| `0x005e` | `NtImpersonateClientOfPort` | 2 |  |
| `0x005f` | `NtImpersonateThread` | 3 | ✅ |
| `0x0060` | `NtInitializeRegistry` | 1 | ✅ |
| `0x0061` | `NtInitiatePowerAction` | 4 |  |
| `0x0062` | `NtIsProcessInJob` | 2 |  |
| `0x0063` | `NtIsSystemResumeAutomatic` | 0 |  |
| `0x0064` | `NtListenPort` | 2 | ✅ |
| `0x0065` | `NtLoadDriver` | 1 |  |
| `0x0066` | `NtLoadKey` | 2 | ✅ |
| `0x0067` | `NtLoadKey2` | 3 |  |
| `0x0068` | `NtLoadKeyEx` | 4 |  |
| `0x0069` | `NtLockFile` | 10 | ✅ |
| `0x006a` | `NtLockProductActivationKeys` | 2 |  |
| `0x006b` | `NtLockRegistryKey` | 1 |  |
| `0x006c` | `NtLockVirtualMemory` | 4 |  |
| `0x006d` | `NtMakePermanentObject` | 1 |  |
| `0x006e` | `NtMakeTemporaryObject` | 1 |  |
| `0x006f` | `NtMapUserPhysicalPages` | 3 |  |
| `0x0070` | `NtMapUserPhysicalPagesScatter` | 3 |  |
| `0x0071` | `NtMapViewOfSection` | 10 | ✅ |
| `0x0072` | `NtModifyBootEntry` | 1 |  |
| `0x0073` | `NtModifyDriverEntry` | 1 |  |
| `0x0074` | `NtNotifyChangeDirectoryFile` | 9 |  |
| `0x0075` | `NtNotifyChangeKey` | 10 |  |
| `0x0076` | `NtNotifyChangeMultipleKeys` | 12 |  |
| `0x0077` | `NtOpenDirectoryObject` | 3 | ✅ |
| `0x0078` | `NtOpenEvent` | 3 | ✅ |
| `0x0079` | `NtOpenEventPair` | 3 |  |
| `0x007a` | `NtOpenFile` | 6 | ✅ |
| `0x007b` | `NtOpenIoCompletion` | 3 | ✅ |
| `0x007c` | `NtOpenJobObject` | 3 |  |
| `0x007d` | `NtOpenKey` | 3 | ✅ |
| `0x007e` | `NtOpenMutant` | 3 | ✅ |
| `0x007f` | `NtOpenObjectAuditAlarm` | 12 |  |
| `0x0080` | `NtOpenProcess` | 4 | ✅ |
| `0x0081` | `NtOpenProcessToken` | 3 | ✅ |
| `0x0082` | `NtOpenProcessTokenEx` | 4 | ✅ |
| `0x0083` | `NtOpenSection` | 3 | ✅ |
| `0x0084` | `NtOpenSemaphore` | 3 | ✅ |
| `0x0085` | `NtOpenSymbolicLinkObject` | 3 | ✅ |
| `0x0086` | `NtOpenThread` | 4 | ✅ |
| `0x0087` | `NtOpenThreadToken` | 4 | ✅ |
| `0x0088` | `NtOpenThreadTokenEx` | 5 | ✅ |
| `0x0089` | `NtOpenTimer` | 3 | ✅ |
| `0x008a` | `NtPlugPlayControl` | 3 | ✅ |
| `0x008b` | `NtPowerInformation` | 5 |  |
| `0x008c` | `NtPrivilegeCheck` | 3 |  |
| `0x008d` | `NtPrivilegeObjectAuditAlarm` | 6 |  |
| `0x008e` | `NtPrivilegedServiceAuditAlarm` | 5 |  |
| `0x008f` | `NtProtectVirtualMemory` | 5 | ✅ |
| `0x0090` | `NtPulseEvent` | 2 | ✅ |
| `0x0091` | `NtQueryAttributesFile` | 2 | ✅ |
| `0x0092` | `NtQueryBootEntryOrder` | 2 |  |
| `0x0093` | `NtQueryBootOptions` | 2 |  |
| `0x0094` | `NtQueryDebugFilterState` | 2 | ✅ |
| `0x0095` | `NtQueryDefaultLocale` | 2 | ✅ |
| `0x0096` | `NtQueryDefaultUILanguage` | 1 | ✅ |
| `0x0097` | `NtQueryDirectoryFile` | 11 | ✅ |
| `0x0098` | `NtQueryDirectoryObject` | 7 |  |
| `0x0099` | `NtQueryDriverEntryOrder` | 2 |  |
| `0x009a` | `NtQueryEaFile` | 9 |  |
| `0x009b` | `NtQueryEvent` | 5 | ✅ |
| `0x009c` | `NtQueryFullAttributesFile` | 2 | ✅ |
| `0x009d` | `NtQueryInformationAtom` | 5 | ✅ |
| `0x009e` | `NtQueryInformationFile` | 5 | ✅ |
| `0x009f` | `NtQueryInformationJobObject` | 5 |  |
| `0x00a0` | `NtQueryInformationPort` | 5 |  |
| `0x00a1` | `NtQueryInformationProcess` | 5 | ✅ |
| `0x00a2` | `NtQueryInformationThread` | 5 | ✅ |
| `0x00a3` | `NtQueryInformationToken` | 5 | ✅ |
| `0x00a4` | `NtQueryInstallUILanguage` | 1 | ✅ |
| `0x00a5` | `NtQueryIntervalProfile` | 2 |  |
| `0x00a6` | `NtQueryIoCompletion` | 5 | ✅ |
| `0x00a7` | `NtQueryKey` | 5 | ✅ |
| `0x00a8` | `NtQueryMultipleValueKey` | 6 |  |
| `0x00a9` | `NtQueryMutant` | 5 |  |
| `0x00aa` | `NtQueryObject` | 5 | ✅ |
| `0x00ab` | `NtQueryOpenSubKeys` | 2 |  |
| `0x00ac` | `NtQueryOpenSubKeysEx` | 4 |  |
| `0x00ad` | `NtQueryPerformanceCounter` | 2 | ✅ |
| `0x00ae` | `NtQueryQuotaInformationFile` | 9 |  |
| `0x00af` | `NtQuerySection` | 5 | ✅ |
| `0x00b0` | `NtQuerySecurityObject` | 5 | ✅ |
| `0x00b1` | `NtQuerySemaphore` | 5 | ✅ |
| `0x00b2` | `NtQuerySymbolicLinkObject` | 3 | ✅ |
| `0x00b3` | `NtQuerySystemEnvironmentValue` | 4 |  |
| `0x00b4` | `NtQuerySystemEnvironmentValueEx` | 5 |  |
| `0x00b5` | `NtQuerySystemInformation` | 4 | ✅ |
| `0x00b6` | `NtQuerySystemTime` | 1 | ✅ |
| `0x00b7` | `NtQueryTimer` | 5 | ✅ |
| `0x00b8` | `NtQueryTimerResolution` | 3 | ✅ |
| `0x00b9` | `NtQueryValueKey` | 6 | ✅ |
| `0x00ba` | `NtQueryVirtualMemory` | 6 | ✅ |
| `0x00bb` | `NtQueryVolumeInformationFile` | 5 | ✅ |
| `0x00bc` | `NtQueueApcThread` | 5 | ✅ |
| `0x00bd` | `NtRaiseException` | 3 | ✅ |
| `0x00be` | `NtRaiseHardError` | 6 | ✅ |
| `0x00bf` | `NtReadFile` | 9 | ✅ |
| `0x00c0` | `NtReadFileScatter` | 9 |  |
| `0x00c1` | `NtReadRequestData` | 6 |  |
| `0x00c2` | `NtReadVirtualMemory` | 5 | ✅ |
| `0x00c3` | `NtRegisterThreadTerminatePort` | 1 | ✅ |
| `0x00c4` | `NtReleaseMutant` | 2 | ✅ |
| `0x00c5` | `NtReleaseSemaphore` | 3 | ✅ |
| `0x00c6` | `NtRemoveIoCompletion` | 5 | ✅ |
| `0x00c7` | `NtRemoveProcessDebug` | 2 |  |
| `0x00c8` | `NtRenameKey` | 2 |  |
| `0x00c9` | `NtReplaceKey` | 3 |  |
| `0x00ca` | `NtReplyPort` | 2 | ✅ |
| `0x00cb` | `NtReplyWaitReceivePort` | 4 | ✅ |
| `0x00cc` | `NtReplyWaitReceivePortEx` | 5 | ✅ |
| `0x00cd` | `NtReplyWaitReplyPort` | 2 |  |
| `0x00ce` | `NtRequestDeviceWakeup` | 1 |  |
| `0x00cf` | `NtRequestPort` | 2 | ✅ |
| `0x00d0` | `NtRequestWaitReplyPort` | 3 | ✅ |
| `0x00d1` | `NtRequestWakeupLatency` | 1 |  |
| `0x00d2` | `NtResetEvent` | 2 | ✅ |
| `0x00d3` | `NtResetWriteWatch` | 3 |  |
| `0x00d4` | `NtRestoreKey` | 3 |  |
| `0x00d5` | `NtResumeProcess` | 1 |  |
| `0x00d6` | `NtResumeThread` | 2 | ✅ |
| `0x00d7` | `NtSaveKey` | 2 |  |
| `0x00d8` | `NtSaveKeyEx` | 3 |  |
| `0x00d9` | `NtSaveMergedKeys` | 3 |  |
| `0x00da` | `NtSecureConnectPort` | 9 | ✅ |
| `0x00db` | `NtSetBootEntryOrder` | 2 |  |
| `0x00dc` | `NtSetBootOptions` | 2 |  |
| `0x00dd` | `NtSetContextThread` | 2 |  |
| `0x00de` | `NtSetDebugFilterState` | 3 |  |
| `0x00df` | `NtSetDefaultHardErrorPort` | 1 | ✅ |
| `0x00e0` | `NtSetDefaultLocale` | 2 | ✅ |
| `0x00e1` | `NtSetDefaultUILanguage` | 1 |  |
| `0x00e2` | `NtSetDriverEntryOrder` | 2 |  |
| `0x00e3` | `NtSetEaFile` | 4 |  |
| `0x00e4` | `NtSetEvent` | 2 | ✅ |
| `0x00e5` | `NtSetEventBoostPriority` | 1 |  |
| `0x00e6` | `NtSetHighEventPair` | 1 |  |
| `0x00e7` | `NtSetHighWaitLowEventPair` | 1 |  |
| `0x00e8` | `NtSetInformationDebugObject` | 5 |  |
| `0x00e9` | `NtSetInformationFile` | 5 | ✅ |
| `0x00ea` | `NtSetInformationJobObject` | 4 |  |
| `0x00eb` | `NtSetInformationKey` | 4 |  |
| `0x00ec` | `NtSetInformationObject` | 4 | ✅ |
| `0x00ed` | `NtSetInformationProcess` | 4 | ✅ |
| `0x00ee` | `NtSetInformationThread` | 4 | ✅ |
| `0x00ef` | `NtSetInformationToken` | 4 |  |
| `0x00f0` | `NtSetIntervalProfile` | 2 |  |
| `0x00f1` | `NtSetIoCompletion` | 5 | ✅ |
| `0x00f2` | `NtSetLdtEntries` | 6 |  |
| `0x00f3` | `NtSetLowEventPair` | 1 |  |
| `0x00f4` | `NtSetLowWaitHighEventPair` | 1 |  |
| `0x00f5` | `NtSetQuotaInformationFile` | 4 |  |
| `0x00f6` | `NtSetSecurityObject` | 3 | ✅ |
| `0x00f7` | `NtSetSystemEnvironmentValue` | 2 |  |
| `0x00f8` | `NtSetSystemEnvironmentValueEx` | 5 |  |
| `0x00f9` | `NtSetSystemInformation` | 3 | ✅ |
| `0x00fa` | `NtSetSystemPowerState` | 3 |  |
| `0x00fb` | `NtSetSystemTime` | 2 |  |
| `0x00fc` | `NtSetThreadExecutionState` | 2 |  |
| `0x00fd` | `NtSetTimer` | 7 | ✅ |
| `0x00fe` | `NtSetTimerResolution` | 3 | ✅ |
| `0x00ff` | `NtSetUuidSeed` | 1 |  |
| `0x0100` | `NtSetValueKey` | 6 | ✅ |
| `0x0101` | `NtSetVolumeInformationFile` | 5 |  |
| `0x0102` | `NtShutdownSystem` | 1 | ✅ |
| `0x0103` | `NtSignalAndWaitForSingleObject` | 4 |  |
| `0x0104` | `NtStartProfile` | 1 |  |
| `0x0105` | `NtStopProfile` | 1 |  |
| `0x0106` | `NtSuspendProcess` | 1 |  |
| `0x0107` | `NtSuspendThread` | 2 | ✅ |
| `0x0108` | `NtSystemDebugControl` | 6 |  |
| `0x0109` | `NtTerminateJobObject` | 2 |  |
| `0x010a` | `NtTerminateProcess` | 2 | ✅ |
| `0x010b` | `NtTerminateThread` | 2 | ✅ |
| `0x010c` | `NtTestAlert` | 0 | ✅ |
| `0x010d` | `NtTraceEvent` | 4 |  |
| `0x010e` | `NtTranslateFilePath` | 4 |  |
| `0x010f` | `NtUnloadDriver` | 1 |  |
| `0x0110` | `NtUnloadKey` | 1 | ✅ |
| `0x0111` | `NtUnloadKey2` | 2 |  |
| `0x0112` | `NtUnloadKeyEx` | 2 |  |
| `0x0113` | `NtUnlockFile` | 5 | ✅ |
| `0x0114` | `NtUnlockVirtualMemory` | 4 |  |
| `0x0115` | `NtUnmapViewOfSection` | 2 | ✅ |
| `0x0116` | `NtVdmControl` | 2 |  |
| `0x0117` | `NtWaitForDebugEvent` | 4 |  |
| `0x0118` | `NtWaitForMultipleObjects` | 5 | ✅ |
| `0x0119` | `NtWaitForSingleObject` | 3 | ✅ |
| `0x011a` | `NtWaitHighEventPair` | 1 |  |
| `0x011b` | `NtWaitLowEventPair` | 1 |  |
| `0x011c` | `NtWriteFile` | 9 | ✅ |
| `0x011d` | `NtWriteFileGather` | 9 |  |
| `0x011e` | `NtWriteRequestData` | 6 |  |
| `0x011f` | `NtWriteVirtualMemory` | 5 | ✅ |
| `0x0120` | `NtYieldExecution` | 0 |  |
| `0x0121` | `NtCreateKeyedEvent` | 4 | ✅ |
| `0x0122` | `NtOpenKeyedEvent` | 3 | ✅ |
| `0x0123` | `NtReleaseKeyedEvent` | 4 | ✅ |
| `0x0124` | `NtWaitForKeyedEvent` | 4 | ✅ |
| `0x0125` | `NtQueryPortInformationProcess` | 0 |  |
| `0x0126` | `NtGetCurrentProcessorNumber` | 0 |  |
| `0x0127` | `NtWaitForMultipleObjects32` | 5 |  |

## win32k

| Numéro | Service | Arguments | Implémenté |
|---|---|---:|:---:|
| `0x1000` | `NtGdiAbortDoc` | 1 |  |
| `0x1001` | `NtGdiAbortPath` | 1 |  |
| `0x1002` | `NtGdiAddFontResourceW` | 6 |  |
| `0x1003` | `NtGdiAddRemoteFontToDC` | 4 |  |
| `0x1004` | `NtGdiAddFontMemResourceEx` | 5 |  |
| `0x1005` | `NtGdiRemoveMergeFont` | 2 |  |
| `0x1006` | `NtGdiAddRemoteMMInstanceToDC` | 3 |  |
| `0x1007` | `NtGdiAlphaBlend` | 12 | ✅ |
| `0x1008` | `NtGdiAngleArc` | 6 |  |
| `0x1009` | `NtGdiAnyLinkedFonts` | 0 |  |
| `0x100a` | `NtGdiFontIsLinked` | 1 |  |
| `0x100b` | `NtGdiArcInternal` | 10 |  |
| `0x100c` | `NtGdiBeginPath` | 1 |  |
| `0x100d` | `NtGdiBitBlt` | 11 | ✅ |
| `0x100e` | `NtGdiCancelDC` | 1 |  |
| `0x100f` | `NtGdiCheckBitmapBits` | 8 |  |
| `0x1010` | `NtGdiCloseFigure` | 1 |  |
| `0x1011` | `NtGdiClearBitmapAttributes` | 2 |  |
| `0x1012` | `NtGdiClearBrushAttributes` | 2 |  |
| `0x1013` | `NtGdiColorCorrectPalette` | 6 |  |
| `0x1014` | `NtGdiCombineRgn` | 4 | ✅ |
| `0x1015` | `NtGdiCombineTransform` | 3 |  |
| `0x1016` | `NtGdiComputeXformCoefficients` | 1 |  |
| `0x1017` | `NtGdiConsoleTextOut` | 4 |  |
| `0x1018` | `NtGdiConvertMetafileRect` | 2 |  |
| `0x1019` | `NtGdiCreateBitmap` | 5 | ✅ |
| `0x101a` | `NtGdiCreateClientObj` | 1 |  |
| `0x101b` | `NtGdiCreateColorSpace` | 1 |  |
| `0x101c` | `NtGdiCreateColorTransform` | 8 |  |
| `0x101d` | `NtGdiCreateCompatibleBitmap` | 3 | ✅ |
| `0x101e` | `NtGdiCreateCompatibleDC` | 1 | ✅ |
| `0x101f` | `NtGdiCreateDIBBrush` | 6 |  |
| `0x1020` | `NtGdiCreateDIBitmapInternal` | 11 | ✅ |
| `0x1021` | `NtGdiCreateDIBSection` | 9 | ✅ |
| `0x1022` | `NtGdiCreateEllipticRgn` | 4 |  |
| `0x1023` | `NtGdiCreateHalftonePalette` | 1 |  |
| `0x1024` | `NtGdiCreateHatchBrushInternal` | 3 |  |
| `0x1025` | `NtGdiCreateMetafileDC` | 1 |  |
| `0x1026` | `NtGdiCreatePaletteInternal` | 2 |  |
| `0x1027` | `NtGdiCreatePatternBrushInternal` | 3 | ✅ |
| `0x1028` | `NtGdiCreatePen` | 4 | ✅ |
| `0x1029` | `NtGdiCreateRectRgn` | 4 | ✅ |
| `0x102a` | `NtGdiCreateRoundRectRgn` | 6 |  |
| `0x102b` | `NtGdiCreateServerMetaFile` | 6 |  |
| `0x102c` | `NtGdiCreateSolidBrush` | 2 | ✅ |
| `0x102d` | `NtGdiD3dContextCreate` | 4 |  |
| `0x102e` | `NtGdiD3dContextDestroy` | 1 |  |
| `0x102f` | `NtGdiD3dContextDestroyAll` | 1 |  |
| `0x1030` | `NtGdiD3dValidateTextureStageState` | 1 |  |
| `0x1031` | `NtGdiD3dDrawPrimitives2` | 7 |  |
| `0x1032` | `NtGdiDdGetDriverState` | 1 |  |
| `0x1033` | `NtGdiDdAddAttachedSurface` | 3 |  |
| `0x1034` | `NtGdiDdAlphaBlt` | 3 |  |
| `0x1035` | `NtGdiDdAttachSurface` | 2 |  |
| `0x1036` | `NtGdiDdBeginMoCompFrame` | 2 |  |
| `0x1037` | `NtGdiDdBlt` | 3 |  |
| `0x1038` | `NtGdiDdCanCreateSurface` | 2 |  |
| `0x1039` | `NtGdiDdCanCreateD3DBuffer` | 2 |  |
| `0x103a` | `NtGdiDdColorControl` | 2 |  |
| `0x103b` | `NtGdiDdCreateDirectDrawObject` | 1 |  |
| `0x103c` | `NtGdiDdCreateSurface` | 8 |  |
| `0x103d` | `NtGdiDdCreateD3DBuffer` | 8 |  |
| `0x103e` | `NtGdiDdCreateMoComp` | 2 |  |
| `0x103f` | `NtGdiDdCreateSurfaceObject` | 6 |  |
| `0x1040` | `NtGdiDdDeleteDirectDrawObject` | 1 |  |
| `0x1041` | `NtGdiDdDeleteSurfaceObject` | 1 |  |
| `0x1042` | `NtGdiDdDestroyMoComp` | 2 |  |
| `0x1043` | `NtGdiDdDestroySurface` | 2 |  |
| `0x1044` | `NtGdiDdDestroyD3DBuffer` | 1 |  |
| `0x1045` | `NtGdiDdEndMoCompFrame` | 2 |  |
| `0x1046` | `NtGdiDdFlip` | 5 |  |
| `0x1047` | `NtGdiDdFlipToGDISurface` | 2 |  |
| `0x1048` | `NtGdiDdGetAvailDriverMemory` | 2 |  |
| `0x1049` | `NtGdiDdGetBltStatus` | 2 |  |
| `0x104a` | `NtGdiDdGetDC` | 2 |  |
| `0x104b` | `NtGdiDdGetDriverInfo` | 2 |  |
| `0x104c` | `NtGdiDdGetDxHandle` | 3 |  |
| `0x104d` | `NtGdiDdGetFlipStatus` | 2 |  |
| `0x104e` | `NtGdiDdGetInternalMoCompInfo` | 2 |  |
| `0x104f` | `NtGdiDdGetMoCompBuffInfo` | 2 |  |
| `0x1050` | `NtGdiDdGetMoCompGuids` | 2 |  |
| `0x1051` | `NtGdiDdGetMoCompFormats` | 2 |  |
| `0x1052` | `NtGdiDdGetScanLine` | 2 |  |
| `0x1053` | `NtGdiDdLock` | 3 |  |
| `0x1054` | `NtGdiDdLockD3D` | 2 |  |
| `0x1055` | `NtGdiDdQueryDirectDrawObject` | 11 |  |
| `0x1056` | `NtGdiDdQueryMoCompStatus` | 2 |  |
| `0x1057` | `NtGdiDdReenableDirectDrawObject` | 2 |  |
| `0x1058` | `NtGdiDdReleaseDC` | 1 |  |
| `0x1059` | `NtGdiDdRenderMoComp` | 2 |  |
| `0x105a` | `NtGdiDdResetVisrgn` | 2 |  |
| `0x105b` | `NtGdiDdSetColorKey` | 2 |  |
| `0x105c` | `NtGdiDdSetExclusiveMode` | 2 |  |
| `0x105d` | `NtGdiDdSetGammaRamp` | 3 |  |
| `0x105e` | `NtGdiDdCreateSurfaceEx` | 3 |  |
| `0x105f` | `NtGdiDdSetOverlayPosition` | 3 |  |
| `0x1060` | `NtGdiDdUnattachSurface` | 2 |  |
| `0x1061` | `NtGdiDdUnlock` | 2 |  |
| `0x1062` | `NtGdiDdUnlockD3D` | 2 |  |
| `0x1063` | `NtGdiDdUpdateOverlay` | 3 |  |
| `0x1064` | `NtGdiDdWaitForVerticalBlank` | 2 |  |
| `0x1065` | `NtGdiDvpCanCreateVideoPort` | 2 |  |
| `0x1066` | `NtGdiDvpColorControl` | 2 |  |
| `0x1067` | `NtGdiDvpCreateVideoPort` | 2 |  |
| `0x1068` | `NtGdiDvpDestroyVideoPort` | 2 |  |
| `0x1069` | `NtGdiDvpFlipVideoPort` | 4 |  |
| `0x106a` | `NtGdiDvpGetVideoPortBandwidth` | 2 |  |
| `0x106b` | `NtGdiDvpGetVideoPortField` | 2 |  |
| `0x106c` | `NtGdiDvpGetVideoPortFlipStatus` | 2 |  |
| `0x106d` | `NtGdiDvpGetVideoPortInputFormats` | 2 |  |
| `0x106e` | `NtGdiDvpGetVideoPortLine` | 2 |  |
| `0x106f` | `NtGdiDvpGetVideoPortOutputFormats` | 2 |  |
| `0x1070` | `NtGdiDvpGetVideoPortConnectInfo` | 2 |  |
| `0x1071` | `NtGdiDvpGetVideoSignalStatus` | 2 |  |
| `0x1072` | `NtGdiDvpUpdateVideoPort` | 4 |  |
| `0x1073` | `NtGdiDvpWaitForVideoPortSync` | 2 |  |
| `0x1074` | `NtGdiDvpAcquireNotification` | 3 |  |
| `0x1075` | `NtGdiDvpReleaseNotification` | 2 |  |
| `0x1076` | `NtGdiDxgGenericThunk` | 6 |  |
| `0x1077` | `NtGdiDeleteClientObj` | 1 |  |
| `0x1078` | `NtGdiDeleteColorSpace` | 1 |  |
| `0x1079` | `NtGdiDeleteColorTransform` | 2 |  |
| `0x107a` | `NtGdiDeleteObjectApp` | 1 | ✅ |
| `0x107b` | `NtGdiDescribePixelFormat` | 4 | ✅ |
| `0x107c` | `NtGdiGetPerBandInfo` | 2 |  |
| `0x107d` | `NtGdiDoBanding` | 4 |  |
| `0x107e` | `NtGdiDoPalette` | 6 | ✅ |
| `0x107f` | `NtGdiDrawEscape` | 4 |  |
| `0x1080` | `NtGdiEllipse` | 5 | ✅ |
| `0x1081` | `NtGdiEnableEudc` | 1 |  |
| `0x1082` | `NtGdiEndDoc` | 1 |  |
| `0x1083` | `NtGdiEndPage` | 1 |  |
| `0x1084` | `NtGdiEndPath` | 1 |  |
| `0x1085` | `NtGdiEnumFontChunk` | 5 |  |
| `0x1086` | `NtGdiEnumFontClose` | 1 |  |
| `0x1087` | `NtGdiEnumFontOpen` | 7 |  |
| `0x1088` | `NtGdiEnumObjects` | 4 |  |
| `0x1089` | `NtGdiEqualRgn` | 2 |  |
| `0x108a` | `NtGdiEudcLoadUnloadLink` | 7 |  |
| `0x108b` | `NtGdiExcludeClipRect` | 5 | ✅ |
| `0x108c` | `NtGdiExtCreatePen` | 11 | ✅ |
| `0x108d` | `NtGdiExtCreateRegion` | 3 | ✅ |
| `0x108e` | `NtGdiExtEscape` | 8 | ✅ |
| `0x108f` | `NtGdiExtFloodFill` | 5 |  |
| `0x1090` | `NtGdiExtGetObjectW` | 3 | ✅ |
| `0x1091` | `NtGdiExtSelectClipRgn` | 3 | ✅ |
| `0x1092` | `NtGdiExtTextOutW` | 9 | ✅ |
| `0x1093` | `NtGdiFillPath` | 1 |  |
| `0x1094` | `NtGdiFillRgn` | 3 |  |
| `0x1095` | `NtGdiFlattenPath` | 1 |  |
| `0x1096` | `NtGdiFlush` | 0 | ✅ |
| `0x1097` | `NtGdiForceUFIMapping` | 2 |  |
| `0x1098` | `NtGdiFrameRgn` | 5 |  |
| `0x1099` | `NtGdiFullscreenControl` | 5 |  |
| `0x109a` | `NtGdiGetAndSetDCDword` | 4 |  |
| `0x109b` | `NtGdiGetAppClipBox` | 2 | ✅ |
| `0x109c` | `NtGdiGetBitmapBits` | 3 |  |
| `0x109d` | `NtGdiGetBitmapDimension` | 2 |  |
| `0x109e` | `NtGdiGetBoundsRect` | 3 |  |
| `0x109f` | `NtGdiGetCharABCWidthsW` | 6 | ✅ |
| `0x10a0` | `NtGdiGetCharacterPlacementW` | 6 |  |
| `0x10a1` | `NtGdiGetCharSet` | 1 |  |
| `0x10a2` | `NtGdiGetCharWidthW` | 6 | ✅ |
| `0x10a3` | `NtGdiGetCharWidthInfo` | 2 |  |
| `0x10a4` | `NtGdiGetColorAdjustment` | 2 |  |
| `0x10a5` | `NtGdiGetColorSpaceforBitmap` | 1 |  |
| `0x10a6` | `NtGdiGetDCDword` | 3 | ✅ |
| `0x10a7` | `NtGdiGetDCforBitmap` | 1 |  |
| `0x10a8` | `NtGdiGetDCObject` | 2 | ✅ |
| `0x10a9` | `NtGdiGetDCPoint` | 3 |  |
| `0x10aa` | `NtGdiGetDeviceCaps` | 2 |  |
| `0x10ab` | `NtGdiGetDeviceGammaRamp` | 2 |  |
| `0x10ac` | `NtGdiGetDeviceCapsAll` | 2 |  |
| `0x10ad` | `NtGdiGetDIBitsInternal` | 9 | ✅ |
| `0x10ae` | `NtGdiGetETM` | 2 |  |
| `0x10af` | `NtGdiGetEudcTimeStampEx` | 3 |  |
| `0x10b0` | `NtGdiGetFontData` | 5 | ✅ |
| `0x10b1` | `NtGdiGetFontResourceInfoInternalW` | 7 |  |
| `0x10b2` | `NtGdiGetGlyphIndicesW` | 5 | ✅ |
| `0x10b3` | `NtGdiGetGlyphIndicesWInternal` | 6 |  |
| `0x10b4` | `NtGdiGetGlyphOutline` | 8 | ✅ |
| `0x10b5` | `NtGdiGetKerningPairs` | 3 |  |
| `0x10b6` | `NtGdiGetLinkedUFIs` | 3 |  |
| `0x10b7` | `NtGdiGetMiterLimit` | 2 |  |
| `0x10b8` | `NtGdiGetMonitorID` | 3 |  |
| `0x10b9` | `NtGdiGetNearestColor` | 2 | ✅ |
| `0x10ba` | `NtGdiGetNearestPaletteIndex` | 2 |  |
| `0x10bb` | `NtGdiGetObjectBitmapHandle` | 2 |  |
| `0x10bc` | `NtGdiGetOutlineTextMetricsInternalW` | 4 | ✅ |
| `0x10bd` | `NtGdiGetPath` | 4 |  |
| `0x10be` | `NtGdiGetPixel` | 3 | ✅ |
| `0x10bf` | `NtGdiGetRandomRgn` | 3 | ✅ |
| `0x10c0` | `NtGdiGetRasterizerCaps` | 2 |  |
| `0x10c1` | `NtGdiGetRealizationInfo` | 3 |  |
| `0x10c2` | `NtGdiGetRegionData` | 3 | ✅ |
| `0x10c3` | `NtGdiGetRgnBox` | 2 | ✅ |
| `0x10c4` | `NtGdiGetServerMetaFileBits` | 7 |  |
| `0x10c5` | `NtGdiGetSpoolMessage` | 4 |  |
| `0x10c6` | `NtGdiGetStats` | 5 |  |
| `0x10c7` | `NtGdiGetStockObject` | 1 | ✅ |
| `0x10c8` | `NtGdiGetStringBitmapW` | 5 |  |
| `0x10c9` | `NtGdiGetSystemPaletteUse` | 1 |  |
| `0x10ca` | `NtGdiGetTextCharsetInfo` | 3 |  |
| `0x10cb` | `NtGdiGetTextExtent` | 5 | ✅ |
| `0x10cc` | `NtGdiGetTextExtentExW` | 8 | ✅ |
| `0x10cd` | `NtGdiGetTextFaceW` | 4 |  |
| `0x10ce` | `NtGdiGetTextMetricsW` | 3 | ✅ |
| `0x10cf` | `NtGdiGetTransform` | 3 | ✅ |
| `0x10d0` | `NtGdiGetUFI` | 6 |  |
| `0x10d1` | `NtGdiGetEmbUFI` | 7 |  |
| `0x10d2` | `NtGdiGetUFIPathname` | 10 |  |
| `0x10d3` | `NtGdiGetEmbedFonts` | 0 |  |
| `0x10d4` | `NtGdiChangeGhostFont` | 2 |  |
| `0x10d5` | `NtGdiAddEmbFontToDC` | 2 |  |
| `0x10d6` | `NtGdiGetFontUnicodeRanges` | 2 |  |
| `0x10d7` | `NtGdiGetWidthTable` | 7 |  |
| `0x10d8` | `NtGdiGradientFill` | 6 | ✅ |
| `0x10d9` | `NtGdiHfontCreate` | 5 | ✅ |
| `0x10da` | `NtGdiIcmBrushInfo` | 8 |  |
| `0x10db` | `NtGdiInit` | 0 | ✅ |
| `0x10dc` | `NtGdiInitSpool` | 0 |  |
| `0x10dd` | `NtGdiIntersectClipRect` | 5 | ✅ |
| `0x10de` | `NtGdiInvertRgn` | 2 |  |
| `0x10df` | `NtGdiLineTo` | 3 | ✅ |
| `0x10e0` | `NtGdiMakeFontDir` | 5 |  |
| `0x10e1` | `NtGdiMakeInfoDC` | 2 |  |
| `0x10e2` | `NtGdiMaskBlt` | 13 |  |
| `0x10e3` | `NtGdiModifyWorldTransform` | 3 | ✅ |
| `0x10e4` | `NtGdiMonoBitmap` | 1 |  |
| `0x10e5` | `NtGdiMoveTo` | 4 | ✅ |
| `0x10e6` | `NtGdiOffsetClipRgn` | 3 |  |
| `0x10e7` | `NtGdiOffsetRgn` | 3 | ✅ |
| `0x10e8` | `NtGdiOpenDCW` | 7 | ✅ |
| `0x10e9` | `NtGdiPatBlt` | 6 | ✅ |
| `0x10ea` | `NtGdiPolyPatBlt` | 5 |  |
| `0x10eb` | `NtGdiPathToRegion` | 1 |  |
| `0x10ec` | `NtGdiPlgBlt` | 11 |  |
| `0x10ed` | `NtGdiPolyDraw` | 4 |  |
| `0x10ee` | `NtGdiPolyPolyDraw` | 5 | ✅ |
| `0x10ef` | `NtGdiPolyTextOutW` | 4 |  |
| `0x10f0` | `NtGdiPtInRegion` | 3 |  |
| `0x10f1` | `NtGdiPtVisible` | 3 |  |
| `0x10f2` | `NtGdiQueryFonts` | 3 |  |
| `0x10f3` | `NtGdiQueryFontAssocInfo` | 1 |  |
| `0x10f4` | `NtGdiRectangle` | 5 | ✅ |
| `0x10f5` | `NtGdiRectInRegion` | 2 |  |
| `0x10f6` | `NtGdiRectVisible` | 2 | ✅ |
| `0x10f7` | `NtGdiRemoveFontResourceW` | 6 |  |
| `0x10f8` | `NtGdiRemoveFontMemResourceEx` | 1 |  |
| `0x10f9` | `NtGdiResetDC` | 5 |  |
| `0x10fa` | `NtGdiResizePalette` | 2 |  |
| `0x10fb` | `NtGdiRestoreDC` | 2 | ✅ |
| `0x10fc` | `NtGdiRoundRect` | 7 |  |
| `0x10fd` | `NtGdiSaveDC` | 1 | ✅ |
| `0x10fe` | `NtGdiScaleViewportExtEx` | 6 |  |
| `0x10ff` | `NtGdiScaleWindowExtEx` | 6 |  |
| `0x1100` | `NtGdiSelectBitmap` | 2 | ✅ |
| `0x1101` | `NtGdiSelectBrush` | 2 |  |
| `0x1102` | `NtGdiSelectClipPath` | 2 |  |
| `0x1103` | `NtGdiSelectFont` | 2 | ✅ |
| `0x1104` | `NtGdiSelectPen` | 2 | ✅ |
| `0x1105` | `NtGdiSetBitmapAttributes` | 2 |  |
| `0x1106` | `NtGdiSetBitmapBits` | 3 |  |
| `0x1107` | `NtGdiSetBitmapDimension` | 4 |  |
| `0x1108` | `NtGdiSetBoundsRect` | 3 |  |
| `0x1109` | `NtGdiSetBrushAttributes` | 2 |  |
| `0x110a` | `NtGdiSetBrushOrg` | 4 | ✅ |
| `0x110b` | `NtGdiSetColorAdjustment` | 2 |  |
| `0x110c` | `NtGdiSetColorSpace` | 2 |  |
| `0x110d` | `NtGdiSetDeviceGammaRamp` | 2 |  |
| `0x110e` | `NtGdiSetDIBitsToDeviceInternal` | 16 | ✅ |
| `0x110f` | `NtGdiSetFontEnumeration` | 1 |  |
| `0x1110` | `NtGdiSetFontXform` | 3 |  |
| `0x1111` | `NtGdiSetIcmMode` | 3 |  |
| `0x1112` | `NtGdiSetLinkedUFIs` | 3 |  |
| `0x1113` | `NtGdiSetMagicColors` | 3 |  |
| `0x1114` | `NtGdiSetMetaRgn` | 1 |  |
| `0x1115` | `NtGdiSetMiterLimit` | 3 |  |
| `0x1116` | `NtGdiGetDeviceWidth` | 1 |  |
| `0x1117` | `NtGdiMirrorWindowOrg` | 1 |  |
| `0x1118` | `NtGdiSetLayout` | 3 |  |
| `0x1119` | `NtGdiSetPixel` | 4 | ✅ |
| `0x111a` | `NtGdiSetPixelFormat` | 2 | ✅ |
| `0x111b` | `NtGdiSetRectRgn` | 5 |  |
| `0x111c` | `NtGdiSetSystemPaletteUse` | 2 |  |
| `0x111d` | `NtGdiSetTextJustification` | 3 |  |
| `0x111e` | `NtGdiSetupPublicCFONT` | 3 |  |
| `0x111f` | `NtGdiSetVirtualResolution` | 5 |  |
| `0x1120` | `NtGdiSetSizeDevice` | 3 |  |
| `0x1121` | `NtGdiStartDoc` | 4 |  |
| `0x1122` | `NtGdiStartPage` | 1 |  |
| `0x1123` | `NtGdiStretchBlt` | 12 | ✅ |
| `0x1124` | `NtGdiStretchDIBitsInternal` | 16 | ✅ |
| `0x1125` | `NtGdiStrokeAndFillPath` | 1 |  |
| `0x1126` | `NtGdiStrokePath` | 1 |  |
| `0x1127` | `NtGdiSwapBuffers` | 1 | ✅ |
| `0x1128` | `NtGdiTransformPoints` | 5 | ✅ |
| `0x1129` | `NtGdiTransparentBlt` | 11 | ✅ |
| `0x112a` | `NtGdiUnloadPrinterDriver` | 2 |  |
| `0x112b` | `NtGdiUnmapMemFont` | 1 |  |
| `0x112c` | `NtGdiUnrealizeObject` | 1 |  |
| `0x112d` | `NtGdiUpdateColors` | 1 |  |
| `0x112e` | `NtGdiWidenPath` | 1 |  |
| `0x112f` | `NtUserActivateKeyboardLayout` | 2 |  |
| `0x1130` | `NtUserAlterWindowStyle` | 3 | ✅ |
| `0x1131` | `NtUserAssociateInputContext` | 3 |  |
| `0x1132` | `NtUserAttachThreadInput` | 3 |  |
| `0x1133` | `NtUserBeginPaint` | 2 | ✅ |
| `0x1134` | `NtUserBitBltSysBmp` | 8 |  |
| `0x1135` | `NtUserBlockInput` | 1 |  |
| `0x1136` | `NtUserBuildHimcList` | 4 |  |
| `0x1137` | `NtUserBuildHwndList` | 7 | ✅ |
| `0x1138` | `NtUserBuildNameList` | 4 |  |
| `0x1139` | `NtUserBuildPropList` | 4 |  |
| `0x113a` | `NtUserCallHwnd` | 2 | ✅ |
| `0x113b` | `NtUserCallHwndLock` | 2 | ✅ |
| `0x113c` | `NtUserCallHwndOpt` | 2 | ✅ |
| `0x113d` | `NtUserCallHwndParam` | 3 | ✅ |
| `0x113e` | `NtUserCallHwndParamLock` | 3 | ✅ |
| `0x113f` | `NtUserCallMsgFilter` | 2 | ✅ |
| `0x1140` | `NtUserCallNextHookEx` | 4 | ✅ |
| `0x1141` | `NtUserCallNoParam` | 1 | ✅ |
| `0x1142` | `NtUserCallOneParam` | 2 | ✅ |
| `0x1143` | `NtUserCallTwoParam` | 3 | ✅ |
| `0x1144` | `NtUserChangeClipboardChain` | 2 | ✅ |
| `0x1145` | `NtUserChangeDisplaySettings` | 4 | ✅ |
| `0x1146` | `NtUserCheckImeHotKey` | 2 |  |
| `0x1147` | `NtUserCheckMenuItem` | 3 | ✅ |
| `0x1148` | `NtUserChildWindowFromPointEx` | 4 |  |
| `0x1149` | `NtUserClipCursor` | 1 |  |
| `0x114a` | `NtUserCloseClipboard` | 0 | ✅ |
| `0x114b` | `NtUserCloseDesktop` | 1 | ✅ |
| `0x114c` | `NtUserCloseWindowStation` | 1 | ✅ |
| `0x114d` | `NtUserConsoleControl` | 3 | ✅ |
| `0x114e` | `NtUserConvertMemHandle` | 2 | ✅ |
| `0x114f` | `NtUserCopyAcceleratorTable` | 3 | ✅ |
| `0x1150` | `NtUserCountClipboardFormats` | 0 | ✅ |
| `0x1151` | `NtUserCreateAcceleratorTable` | 2 | ✅ |
| `0x1152` | `NtUserCreateCaret` | 4 | ✅ |
| `0x1153` | `NtUserCreateDesktop` | 5 | ✅ |
| `0x1154` | `NtUserCreateInputContext` | 1 |  |
| `0x1155` | `NtUserCreateLocalMemHandle` | 4 | ✅ |
| `0x1156` | `NtUserCreateWindowEx` | 15 | ✅ |
| `0x1157` | `NtUserCreateWindowStation` | 7 | ✅ |
| `0x1158` | `NtUserDdeGetQualityOfService` | 3 |  |
| `0x1159` | `NtUserDdeInitialize` | 5 |  |
| `0x115a` | `NtUserDdeSetQualityOfService` | 3 |  |
| `0x115b` | `NtUserDeferWindowPos` | 8 | ✅ |
| `0x115c` | `NtUserDefSetText` | 2 | ✅ |
| `0x115d` | `NtUserDeleteMenu` | 3 | ✅ |
| `0x115e` | `NtUserDestroyAcceleratorTable` | 1 | ✅ |
| `0x115f` | `NtUserDestroyCursor` | 2 | ✅ |
| `0x1160` | `NtUserDestroyInputContext` | 1 |  |
| `0x1161` | `NtUserDestroyMenu` | 1 | ✅ |
| `0x1162` | `NtUserDestroyWindow` | 1 | ✅ |
| `0x1163` | `NtUserDisableThreadIme` | 1 |  |
| `0x1164` | `NtUserDispatchMessage` | 1 | ✅ |
| `0x1165` | `NtUserDragDetect` | 3 |  |
| `0x1166` | `NtUserDragObject` | 5 |  |
| `0x1167` | `NtUserDrawAnimatedRects` | 4 |  |
| `0x1168` | `NtUserDrawCaption` | 4 | ✅ |
| `0x1169` | `NtUserDrawCaptionTemp` | 7 |  |
| `0x116a` | `NtUserDrawIconEx` | 11 | ✅ |
| `0x116b` | `NtUserDrawMenuBarTemp` | 5 |  |
| `0x116c` | `NtUserEmptyClipboard` | 0 | ✅ |
| `0x116d` | `NtUserEnableMenuItem` | 3 | ✅ |
| `0x116e` | `NtUserEnableScrollBar` | 3 | ✅ |
| `0x116f` | `NtUserEndDeferWindowPosEx` | 2 | ✅ |
| `0x1170` | `NtUserEndMenu` | 0 | ✅ |
| `0x1171` | `NtUserEndPaint` | 2 | ✅ |
| `0x1172` | `NtUserEnumDisplayDevices` | 4 | ✅ |
| `0x1173` | `NtUserEnumDisplayMonitors` | 5 | ✅ |
| `0x1174` | `NtUserEnumDisplaySettings` | 4 | ✅ |
| `0x1175` | `NtUserEvent` | 1 |  |
| `0x1176` | `NtUserExcludeUpdateRgn` | 2 |  |
| `0x1177` | `NtUserFillWindow` | 4 |  |
| `0x1178` | `NtUserFindExistingCursorIcon` | 3 | ✅ |
| `0x1179` | `NtUserFindWindowEx` | 5 | ✅ |
| `0x117a` | `NtUserFlashWindowEx` | 1 |  |
| `0x117b` | `NtUserGetAltTabInfo` | 6 |  |
| `0x117c` | `NtUserGetAncestor` | 2 | ✅ |
| `0x117d` | `NtUserGetAppImeLevel` | 1 |  |
| `0x117e` | `NtUserGetAsyncKeyState` | 1 | ✅ |
| `0x117f` | `NtUserGetAtomName` | 2 | ✅ |
| `0x1180` | `NtUserGetCaretBlinkTime` | 0 | ✅ |
| `0x1181` | `NtUserGetCaretPos` | 1 | ✅ |
| `0x1182` | `NtUserGetClassInfo` | 5 | ✅ |
| `0x1183` | `NtUserGetClassName` | 3 | ✅ |
| `0x1184` | `NtUserGetClipboardData` | 2 | ✅ |
| `0x1185` | `NtUserGetClipboardFormatName` | 3 | ✅ |
| `0x1186` | `NtUserGetClipboardOwner` | 0 | ✅ |
| `0x1187` | `NtUserGetClipboardSequenceNumber` | 0 | ✅ |
| `0x1188` | `NtUserGetClipboardViewer` | 0 | ✅ |
| `0x1189` | `NtUserGetClipCursor` | 1 |  |
| `0x118a` | `NtUserGetComboBoxInfo` | 2 | ✅ |
| `0x118b` | `NtUserGetControlBrush` | 3 | ✅ |
| `0x118c` | `NtUserGetControlColor` | 4 | ✅ |
| `0x118d` | `NtUserGetCPD` | 3 | ✅ |
| `0x118e` | `NtUserGetCursorFrameInfo` | 4 |  |
| `0x118f` | `NtUserGetCursorInfo` | 1 |  |
| `0x1190` | `NtUserGetDC` | 1 | ✅ |
| `0x1191` | `NtUserGetDCEx` | 3 | ✅ |
| `0x1192` | `NtUserGetDoubleClickTime` | 0 |  |
| `0x1193` | `NtUserGetForegroundWindow` | 0 | ✅ |
| `0x1194` | `NtUserGetGuiResources` | 2 | ✅ |
| `0x1195` | `NtUserGetGUIThreadInfo` | 2 |  |
| `0x1196` | `NtUserGetIconInfo` | 6 | ✅ |
| `0x1197` | `NtUserGetIconSize` | 4 | ✅ |
| `0x1198` | `NtUserGetImeHotKey` | 4 |  |
| `0x1199` | `NtUserGetImeInfoEx` | 2 |  |
| `0x119a` | `NtUserGetInternalWindowPos` | 3 |  |
| `0x119b` | `NtUserGetKeyboardLayoutList` | 2 | ✅ |
| `0x119c` | `NtUserGetKeyboardLayoutName` | 1 |  |
| `0x119d` | `NtUserGetKeyboardState` | 1 | ✅ |
| `0x119e` | `NtUserGetKeyNameText` | 3 | ✅ |
| `0x119f` | `NtUserGetKeyState` | 1 | ✅ |
| `0x11a0` | `NtUserGetListBoxInfo` | 1 |  |
| `0x11a1` | `NtUserGetMenuBarInfo` | 4 | ✅ |
| `0x11a2` | `NtUserGetMenuIndex` | 2 |  |
| `0x11a3` | `NtUserGetMenuItemRect` | 4 | ✅ |
| `0x11a4` | `NtUserGetMessage` | 4 | ✅ |
| `0x11a5` | `NtUserGetMouseMovePointsEx` | 5 |  |
| `0x11a6` | `NtUserGetObjectInformation` | 5 |  |
| `0x11a7` | `NtUserGetOpenClipboardWindow` | 0 | ✅ |
| `0x11a8` | `NtUserGetPriorityClipboardFormat` | 2 | ✅ |
| `0x11a9` | `NtUserGetProcessWindowStation` | 0 | ✅ |
| `0x11aa` | `NtUserGetRawInputBuffer` | 3 |  |
| `0x11ab` | `NtUserGetRawInputData` | 5 |  |
| `0x11ac` | `NtUserGetRawInputDeviceInfo` | 4 |  |
| `0x11ad` | `NtUserGetRawInputDeviceList` | 3 |  |
| `0x11ae` | `NtUserGetRegisteredRawInputDevices` | 3 |  |
| `0x11af` | `NtUserGetScrollBarInfo` | 3 | ✅ |
| `0x11b0` | `NtUserGetSystemMenu` | 2 | ✅ |
| `0x11b1` | `NtUserGetThreadDesktop` | 2 |  |
| `0x11b2` | `NtUserGetThreadState` | 1 | ✅ |
| `0x11b3` | `NtUserGetTitleBarInfo` | 2 |  |
| `0x11b4` | `NtUserGetUpdateRect` | 3 | ✅ |
| `0x11b5` | `NtUserGetUpdateRgn` | 3 | ✅ |
| `0x11b6` | `NtUserGetWindowDC` | 1 | ✅ |
| `0x11b7` | `NtUserGetWindowPlacement` | 2 | ✅ |
| `0x11b8` | `NtUserGetWOWClass` | 2 |  |
| `0x11b9` | `NtUserHardErrorControl` | 3 |  |
| `0x11ba` | `NtUserHideCaret` | 1 | ✅ |
| `0x11bb` | `NtUserHiliteMenuItem` | 4 | ✅ |
| `0x11bc` | `NtUserImpersonateDdeClientWindow` | 2 |  |
| `0x11bd` | `NtUserInitialize` | 3 | ✅ |
| `0x11be` | `NtUserInitializeClientPfnArrays` | 4 | ✅ |
| `0x11bf` | `NtUserInitTask` | 12 |  |
| `0x11c0` | `NtUserInternalGetWindowText` | 3 | ✅ |
| `0x11c1` | `NtUserInvalidateRect` | 3 | ✅ |
| `0x11c2` | `NtUserInvalidateRgn` | 3 | ✅ |
| `0x11c3` | `NtUserIsClipboardFormatAvailable` | 1 | ✅ |
| `0x11c4` | `NtUserKillTimer` | 2 | ✅ |
| `0x11c5` | `NtUserLoadKeyboardLayoutEx` | 7 | ✅ |
| `0x11c6` | `NtUserLockWindowStation` | 1 |  |
| `0x11c7` | `NtUserLockWindowUpdate` | 1 | ✅ |
| `0x11c8` | `NtUserLockWorkStation` | 0 |  |
| `0x11c9` | `NtUserMapVirtualKeyEx` | 4 |  |
| `0x11ca` | `NtUserMenuItemFromPoint` | 4 | ✅ |
| `0x11cb` | `NtUserMessageCall` | 7 | ✅ |
| `0x11cc` | `NtUserMinMaximize` | 3 |  |
| `0x11cd` | `NtUserMNDragLeave` | 0 |  |
| `0x11ce` | `NtUserMNDragOver` | 2 |  |
| `0x11cf` | `NtUserModifyUserStartupInfoFlags` | 2 |  |
| `0x11d0` | `NtUserMoveWindow` | 6 | ✅ |
| `0x11d1` | `NtUserNotifyIMEStatus` | 3 |  |
| `0x11d2` | `NtUserNotifyProcessCreate` | 4 |  |
| `0x11d3` | `NtUserNotifyWinEvent` | 4 |  |
| `0x11d4` | `NtUserOpenClipboard` | 2 | ✅ |
| `0x11d5` | `NtUserOpenDesktop` | 3 | ✅ |
| `0x11d6` | `NtUserOpenInputDesktop` | 3 |  |
| `0x11d7` | `NtUserOpenWindowStation` | 2 | ✅ |
| `0x11d8` | `NtUserPaintDesktop` | 1 | ✅ |
| `0x11d9` | `NtUserPeekMessage` | 5 | ✅ |
| `0x11da` | `NtUserPostMessage` | 4 | ✅ |
| `0x11db` | `NtUserPostThreadMessage` | 4 | ✅ |
| `0x11dc` | `NtUserPrintWindow` | 3 |  |
| `0x11dd` | `NtUserProcessConnect` | 3 | ✅ |
| `0x11de` | `NtUserQueryInformationThread` | 4 |  |
| `0x11df` | `NtUserQueryInputContext` | 2 |  |
| `0x11e0` | `NtUserQuerySendMessage` | 1 |  |
| `0x11e1` | `NtUserQueryWindow` | 2 | ✅ |
| `0x11e2` | `NtUserRealChildWindowFromPoint` | 3 |  |
| `0x11e3` | `NtUserRealInternalGetMessage` | 6 |  |
| `0x11e4` | `NtUserRealWaitMessageEx` | 2 |  |
| `0x11e5` | `NtUserRedrawWindow` | 4 | ✅ |
| `0x11e6` | `NtUserRegisterClassExWOW` | 7 | ✅ |
| `0x11e7` | `NtUserRegisterUserApiHook` | 4 | ✅ |
| `0x11e8` | `NtUserRegisterHotKey` | 4 | ✅ |
| `0x11e9` | `NtUserRegisterRawInputDevices` | 3 |  |
| `0x11ea` | `NtUserRegisterTasklist` | 1 |  |
| `0x11eb` | `NtUserRegisterWindowMessage` | 1 | ✅ |
| `0x11ec` | `NtUserRemoveMenu` | 3 | ✅ |
| `0x11ed` | `NtUserRemoveProp` | 2 | ✅ |
| `0x11ee` | `NtUserResolveDesktop` | 4 | ✅ |
| `0x11ef` | `NtUserResolveDesktopForWOW` | 1 |  |
| `0x11f0` | `NtUserSBGetParms` | 4 | ✅ |
| `0x11f1` | `NtUserScrollDC` | 7 | ✅ |
| `0x11f2` | `NtUserScrollWindowEx` | 8 | ✅ |
| `0x11f3` | `NtUserSelectPalette` | 3 |  |
| `0x11f4` | `NtUserSendInput` | 3 |  |
| `0x11f5` | `NtUserSetActiveWindow` | 1 | ✅ |
| `0x11f6` | `NtUserSetAppImeLevel` | 2 |  |
| `0x11f7` | `NtUserSetCapture` | 1 | ✅ |
| `0x11f8` | `NtUserSetClassLong` | 4 |  |
| `0x11f9` | `NtUserSetClassWord` | 3 |  |
| `0x11fa` | `NtUserSetClipboardData` | 3 | ✅ |
| `0x11fb` | `NtUserSetClipboardViewer` | 1 | ✅ |
| `0x11fc` | `NtUserSetConsoleReserveKeys` | 2 |  |
| `0x11fd` | `NtUserSetCursor` | 1 | ✅ |
| `0x11fe` | `NtUserSetCursorContents` | 2 |  |
| `0x11ff` | `NtUserSetCursorIconData` | 4 | ✅ |
| `0x1200` | `NtUserSetFocus` | 1 | ✅ |
| `0x1201` | `NtUserSetImeHotKey` | 5 |  |
| `0x1202` | `NtUserSetImeInfoEx` | 1 |  |
| `0x1203` | `NtUserSetImeOwnerWindow` | 2 |  |
| `0x1204` | `NtUserSetInformationProcess` | 4 |  |
| `0x1205` | `NtUserSetInformationThread` | 4 | ✅ |
| `0x1206` | `NtUserSetInternalWindowPos` | 4 |  |
| `0x1207` | `NtUserSetKeyboardState` | 1 |  |
| `0x1208` | `NtUserSetLogonNotifyWindow` | 1 | ✅ |
| `0x1209` | `NtUserSetMenu` | 3 | ✅ |
| `0x120a` | `NtUserSetMenuContextHelpId` | 2 | ✅ |
| `0x120b` | `NtUserSetMenuDefaultItem` | 3 | ✅ |
| `0x120c` | `NtUserSetMenuFlagRtoL` | 1 | ✅ |
| `0x120d` | `NtUserSetObjectInformation` | 4 |  |
| `0x120e` | `NtUserSetParent` | 2 | ✅ |
| `0x120f` | `NtUserSetProcessWindowStation` | 1 | ✅ |
| `0x1210` | `NtUserSetProp` | 3 | ✅ |
| `0x1211` | `NtUserSetScrollInfo` | 4 | ✅ |
| `0x1212` | `NtUserSetShellWindowEx` | 2 | ✅ |
| `0x1213` | `NtUserSetSysColors` | 4 | ✅ |
| `0x1214` | `NtUserSetSystemCursor` | 2 | ✅ |
| `0x1215` | `NtUserSetSystemMenu` | 2 | ✅ |
| `0x1216` | `NtUserSetSystemTimer` | 4 | ✅ |
| `0x1217` | `NtUserSetThreadDesktop` | 1 | ✅ |
| `0x1218` | `NtUserSetThreadLayoutHandles` | 2 |  |
| `0x1219` | `NtUserSetThreadState` | 2 |  |
| `0x121a` | `NtUserSetTimer` | 4 | ✅ |
| `0x121b` | `NtUserSetWindowFNID` | 2 | ✅ |
| `0x121c` | `NtUserSetWindowLong` | 4 | ✅ |
| `0x121d` | `NtUserSetWindowPlacement` | 2 | ✅ |
| `0x121e` | `NtUserSetWindowPos` | 7 | ✅ |
| `0x121f` | `NtUserSetWindowRgn` | 3 | ✅ |
| `0x1220` | `NtUserSetWindowsHookAW` | 3 | ✅ |
| `0x1221` | `NtUserSetWindowsHookEx` | 6 | ✅ |
| `0x1222` | `NtUserSetWindowStationUser` | 4 | ✅ |
| `0x1223` | `NtUserSetWindowWord` | 3 |  |
| `0x1224` | `NtUserSetWinEventHook` | 8 |  |
| `0x1225` | `NtUserShowCaret` | 1 | ✅ |
| `0x1226` | `NtUserShowScrollBar` | 3 | ✅ |
| `0x1227` | `NtUserShowWindow` | 2 | ✅ |
| `0x1228` | `NtUserShowWindowAsync` | 2 | ✅ |
| `0x1229` | `NtUserSoundSentry` | 0 |  |
| `0x122a` | `NtUserSwitchDesktop` | 1 | ✅ |
| `0x122b` | `NtUserSystemParametersInfo` | 4 | ✅ |
| `0x122c` | `NtUserTestForInteractiveUser` | 1 |  |
| `0x122d` | `NtUserThunkedMenuInfo` | 2 | ✅ |
| `0x122e` | `NtUserThunkedMenuItemInfo` | 6 | ✅ |
| `0x122f` | `NtUserToUnicodeEx` | 7 | ✅ |
| `0x1230` | `NtUserTrackMouseEvent` | 1 | ✅ |
| `0x1231` | `NtUserTrackPopupMenuEx` | 6 | ✅ |
| `0x1232` | `NtUserCalcMenuBar` | 5 |  |
| `0x1233` | `NtUserPaintMenuBar` | 6 | ✅ |
| `0x1234` | `NtUserTranslateAccelerator` | 3 | ✅ |
| `0x1235` | `NtUserTranslateMessage` | 2 | ✅ |
| `0x1236` | `NtUserUnhookWindowsHookEx` | 1 | ✅ |
| `0x1237` | `NtUserUnhookWinEvent` | 1 |  |
| `0x1238` | `NtUserUnloadKeyboardLayout` | 1 |  |
| `0x1239` | `NtUserUnlockWindowStation` | 1 |  |
| `0x123a` | `NtUserUnregisterClass` | 3 | ✅ |
| `0x123b` | `NtUserUnregisterUserApiHook` | 0 | ✅ |
| `0x123c` | `NtUserUnregisterHotKey` | 2 | ✅ |
| `0x123d` | `NtUserUpdateInputContext` | 3 |  |
| `0x123e` | `NtUserUpdateInstance` | 3 |  |
| `0x123f` | `NtUserUpdateLayeredWindow` | 10 | ✅ |
| `0x1240` | `NtUserGetLayeredWindowAttributes` | 4 |  |
| `0x1241` | `NtUserSetLayeredWindowAttributes` | 4 |  |
| `0x1242` | `NtUserUpdatePerUserSystemParameters` | 2 | ✅ |
| `0x1243` | `NtUserUserHandleGrantAccess` | 3 |  |
| `0x1244` | `NtUserValidateHandleSecure` | 1 |  |
| `0x1245` | `NtUserValidateRect` | 2 | ✅ |
| `0x1246` | `NtUserValidateTimerCallback` | 1 | ✅ |
| `0x1247` | `NtUserVkKeyScanEx` | 3 |  |
| `0x1248` | `NtUserWaitForInputIdle` | 3 |  |
| `0x1249` | `NtUserWaitForMsgAndEvent` | 1 |  |
| `0x124a` | `NtUserWaitMessage` | 0 | ✅ |
| `0x124b` | `NtUserWin32PoolAllocationStats` | 6 |  |
| `0x124c` | `NtUserWindowFromPoint` | 2 | ✅ |
| `0x124d` | `NtUserYieldTask` | 0 |  |
| `0x124e` | `NtUserRemoteConnect` | 3 |  |
| `0x124f` | `NtUserRemoteRedrawRectangle` | 4 |  |
| `0x1250` | `NtUserRemoteRedrawScreen` | 0 |  |
| `0x1251` | `NtUserRemoteStopScreenUpdates` | 0 |  |
| `0x1252` | `NtUserCtxDisplayIOCtl` | 3 |  |
| `0x1253` | `NtGdiEngAssociateSurface` | 3 |  |
| `0x1254` | `NtGdiEngCreateBitmap` | 6 |  |
| `0x1255` | `NtGdiEngCreateDeviceSurface` | 4 |  |
| `0x1256` | `NtGdiEngCreateDeviceBitmap` | 4 |  |
| `0x1257` | `NtGdiEngCreatePalette` | 6 |  |
| `0x1258` | `NtGdiEngComputeGlyphSet` | 3 |  |
| `0x1259` | `NtGdiEngCopyBits` | 6 |  |
| `0x125a` | `NtGdiEngDeletePalette` | 1 |  |
| `0x125b` | `NtGdiEngDeleteSurface` | 1 |  |
| `0x125c` | `NtGdiEngEraseSurface` | 3 |  |
| `0x125d` | `NtGdiEngUnlockSurface` | 1 |  |
| `0x125e` | `NtGdiEngLockSurface` | 1 |  |
| `0x125f` | `NtGdiEngBitBlt` | 11 |  |
| `0x1260` | `NtGdiEngStretchBlt` | 11 |  |
| `0x1261` | `NtGdiEngPlgBlt` | 11 |  |
| `0x1262` | `NtGdiEngMarkBandingSurface` | 1 |  |
| `0x1263` | `NtGdiEngStrokePath` | 8 |  |
| `0x1264` | `NtGdiEngFillPath` | 7 |  |
| `0x1265` | `NtGdiEngStrokeAndFillPath` | 10 |  |
| `0x1266` | `NtGdiEngPaint` | 5 |  |
| `0x1267` | `NtGdiEngLineTo` | 9 |  |
| `0x1268` | `NtGdiEngAlphaBlend` | 7 |  |
| `0x1269` | `NtGdiEngGradientFill` | 10 |  |
| `0x126a` | `NtGdiEngTransparentBlt` | 8 |  |
| `0x126b` | `NtGdiEngTextOut` | 10 |  |
| `0x126c` | `NtGdiEngStretchBltROP` | 13 |  |
| `0x126d` | `NtGdiXLATEOBJ_cGetPalette` | 4 |  |
| `0x126e` | `NtGdiXLATEOBJ_iXlate` | 2 |  |
| `0x126f` | `NtGdiXLATEOBJ_hGetColorTransform` | 1 |  |
| `0x1270` | `NtGdiCLIPOBJ_bEnum` | 3 |  |
| `0x1271` | `NtGdiCLIPOBJ_cEnumStart` | 5 |  |
| `0x1272` | `NtGdiCLIPOBJ_ppoGetPath` | 1 |  |
| `0x1273` | `NtGdiEngDeletePath` | 1 |  |
| `0x1274` | `NtGdiEngCreateClip` | 0 |  |
| `0x1275` | `NtGdiEngDeleteClip` | 1 |  |
| `0x1276` | `NtGdiBRUSHOBJ_ulGetBrushColor` | 1 |  |
| `0x1277` | `NtGdiBRUSHOBJ_pvAllocRbrush` | 2 |  |
| `0x1278` | `NtGdiBRUSHOBJ_pvGetRbrush` | 1 |  |
| `0x1279` | `NtGdiBRUSHOBJ_hGetColorTransform` | 1 |  |
| `0x127a` | `NtGdiXFORMOBJ_bApplyXform` | 5 |  |
| `0x127b` | `NtGdiXFORMOBJ_iGetXform` | 2 |  |
| `0x127c` | `NtGdiFONTOBJ_vGetInfo` | 3 |  |
| `0x127d` | `NtGdiFONTOBJ_pxoGetXform` | 1 |  |
| `0x127e` | `NtGdiFONTOBJ_cGetGlyphs` | 5 |  |
| `0x127f` | `NtGdiFONTOBJ_pifi` | 1 |  |
| `0x1280` | `NtGdiFONTOBJ_pfdg` | 1 |  |
| `0x1281` | `NtGdiFONTOBJ_pQueryGlyphAttrs` | 2 |  |
| `0x1282` | `NtGdiFONTOBJ_pvTrueTypeFontFile` | 2 |  |
| `0x1283` | `NtGdiFONTOBJ_cGetAllGlyphHandles` | 2 |  |
| `0x1284` | `NtGdiSTROBJ_bEnum` | 3 |  |
| `0x1285` | `NtGdiSTROBJ_bEnumPositionsOnly` | 3 |  |
| `0x1286` | `NtGdiSTROBJ_bGetAdvanceWidths` | 4 |  |
| `0x1287` | `NtGdiSTROBJ_vEnumStart` | 1 |  |
| `0x1288` | `NtGdiSTROBJ_dwGetCodePage` | 1 |  |
| `0x1289` | `NtGdiPATHOBJ_vGetBounds` | 2 |  |
| `0x128a` | `NtGdiPATHOBJ_bEnum` | 2 |  |
| `0x128b` | `NtGdiPATHOBJ_vEnumStart` | 1 |  |
| `0x128c` | `NtGdiPATHOBJ_vEnumStartClipLines` | 4 |  |
| `0x128d` | `NtGdiPATHOBJ_bEnumClipLines` | 3 |  |
| `0x128e` | `NtGdiGetDhpdev` | 1 |  |
| `0x128f` | `NtGdiEngCheckAbort` | 1 |  |
| `0x1290` | `NtGdiHT_Get8BPPFormatPalette` | 4 |  |
| `0x1291` | `NtGdiHT_Get8BPPMaskPalette` | 6 |  |
| `0x1292` | `NtGdiUpdateTransform` | 1 |  |
| `0x1293` | `NtGdiSetPUMPDOBJ` | 4 |  |
| `0x1294` | `NtGdiBRUSHOBJ_DeleteRbrush` | 2 |  |
| `0x1295` | `NtGdiUMPDEngFreeUserMem` | 1 |  |
| `0x1296` | `NtGdiDrawStream` | 3 |  |
| `0x1297` | `NtUserDbgWin32HeapFail` | 2 |  |
| `0x1298` | `NtUserDbgWin32HeapStat` | 2 |  |
| `0x1299` | `NtUserSetDbgTag` | 2 |  |
| `0x129a` | `NtUserSetDbgTagCount` | 1 |  |
| `0x129b` | `NtUserSetRipFlags` | 1 |  |
| `0x129c` | `NtGdiMakeObjectXferable` | 2 |  |
| `0x129d` | `NtDxEngGetRedirectionBitmap` | 1 |  |
| `0x129e` | `NtGdiSetViewportOrgEx` | 4 |  |
| `0x129f` | `NtGdiSetWindowOrgEx` | 4 |  |
| `0x12a0` | `NtGdiGetFontFamilyInfo` | 4 | ✅ |
| `0x12a1` | `NtGdiOffsetViewportOrgEx` | 4 |  |
| `0x12a2` | `NtGdiOffsetWindowOrgEx` | 4 |  |
| `0x12a3` | `NtUserGetMonitorInfo` | 2 | ✅ |
| `0x12a4` | `NtUserMonitorFromPoint` | 3 | ✅ |
| `0x12a5` | `NtUserMonitorFromRect` | 2 | ✅ |
| `0x12a6` | `NtUserMonitorFromWindow` | 2 | ✅ |
| `0x12a7` | `NtUserSetScrollBarInfo` | 3 | ✅ |
| `0x12a8` | `NtGdiDdDDICreateDCFromMemory` | 1 |  |
| `0x12a9` | `NtGdiDdDDIDestroyDCFromMemory` | 1 |  |
| `0x12aa` | `NtGdiDdDDICheckExclusiveOwnership` | 0 |  |
| `0x12ab` | `NtGdiDdDDICreateAllocation` | 1 |  |
| `0x12ac` | `NtGdiDdDDICheckMonitorPowerState` | 1 |  |
| `0x12ad` | `NtGdiDdDDICheckOcclusion` | 1 |  |
| `0x12ae` | `NtGdiDdDDICloseAdapter` | 1 |  |
| `0x12af` | `NtGdiDdDDICreateContext` | 1 |  |
| `0x12b0` | `NtGdiDdDDICreateDevice` | 1 |  |
| `0x12b1` | `NtGdiDdDDICreateOverlay` | 1 |  |
| `0x12b2` | `NtGdiDdDDICreateSynchronizationObject` | 1 |  |
| `0x12b3` | `NtGdiDdDDIWaitForVerticalBlankEvent` | 1 |  |
| `0x12b4` | `NtGdiDdDDIWaitForIdle` | 1 |  |
| `0x12b5` | `NtGdiDdDDIUpdateOverlay` | 1 |  |
| `0x12b6` | `NtGdiDdDDIUnlock` | 1 |  |
| `0x12b7` | `NtGdiDdDDIDestroyAllocation` | 1 |  |
| `0x12b8` | `NtGdiDdDDIDestroyContext` | 1 |  |
| `0x12b9` | `NtGdiDdDDIDestroyDevice` | 1 |  |
| `0x12ba` | `NtGdiDdDDIDestroyOverlay` | 1 |  |
| `0x12bb` | `NtGdiDdDDIDestroySynchronizationObject` | 1 |  |
| `0x12bc` | `NtGdiDdDDIEscape` | 1 |  |
| `0x12bd` | `NtGdiDdDDIFlipOverlay` | 1 |  |
| `0x12be` | `NtGdiDdDDIGetContextSchedulingPriority` | 1 |  |
| `0x12bf` | `NtGdiDdDDIGetDeviceState` | 1 |  |
| `0x12c0` | `NtGdiDdDDIGetDisplayModeList` | 1 |  |
| `0x12c1` | `NtGdiDdDDIGetMultisampleMethodList` | 1 |  |
| `0x12c2` | `NtGdiDdDDIGetPresentHistory` | 1 |  |
| `0x12c3` | `NtGdiDdDDIGetProcessSchedulingPriorityClass` | 2 |  |
| `0x12c4` | `NtGdiDdDDIGetRuntimeData` | 1 |  |
| `0x12c5` | `NtGdiDdDDIGetScanLine` | 1 |  |
| `0x12c6` | `NtGdiDdDDIGetSharedPrimaryHandle` | 1 |  |
| `0x12c7` | `NtGdiDdDDIInvalidateActiveVidPn` | 1 |  |
| `0x12c8` | `NtGdiDdDDILock` | 1 |  |
| `0x12c9` | `NtGdiDdDDIOpenAdapterFromDeviceName` | 1 |  |
| `0x12ca` | `NtGdiDdDDIOpenAdapterFromGdiDisplayName` | 1 |  |
| `0x12cb` | `NtGdiDdDDIOpenAdapterFromHdc` | 1 |  |
| `0x12cc` | `NtGdiDdDDIOpenResource` | 1 |  |
| `0x12cd` | `NtGdiDdDDIPollDisplayChildren` | 1 |  |
| `0x12ce` | `NtGdiDdDDIPresent` | 1 |  |
| `0x12cf` | `NtGdiDdDDIQueryAdapterInfo` | 1 |  |
| `0x12d0` | `NtGdiDdDDIQueryAllocationResidency` | 1 |  |
| `0x12d1` | `NtGdiDdDDIQueryResourceInfo` | 1 |  |
| `0x12d2` | `NtGdiDdDDIQueryStatistics` | 1 |  |
| `0x12d3` | `NtGdiDdDDIReleaseProcessVidPnSourceOwners` | 1 |  |
| `0x12d4` | `NtGdiDdDDIRender` | 1 |  |
| `0x12d5` | `NtGdiDdDDISetAllocationPriority` | 1 |  |
| `0x12d6` | `NtGdiDdDDISetContextSchedulingPriority` | 1 |  |
| `0x12d7` | `NtGdiDdDDISetDisplayMode` | 1 |  |
| `0x12d8` | `NtGdiDdDDISetDisplayPrivateDriverFormat` | 1 |  |
| `0x12d9` | `NtGdiDdDDISetGammaRamp` | 1 |  |
| `0x12da` | `NtGdiDdDDISetProcessSchedulingPriorityClass` | 2 |  |
| `0x12db` | `NtGdiDdDDISetQueuedLimit` | 1 |  |
| `0x12dc` | `NtGdiDdDDISetVidPnSourceOwner` | 1 |  |
| `0x12dd` | `NtGdiDdDDISharedPrimaryLockNotification` | 1 |  |
| `0x12de` | `NtGdiDdDDISharedPrimaryUnLockNotification` | 1 |  |
| `0x12df` | `NtGdiDdDDISignalSynchronizationObject` | 1 |  |
| `0x12e0` | `NtGdiDdDDIWaitForSynchronizationObject` | 1 |  |
