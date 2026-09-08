import AsyncStorage from '@react-native-async-storage/async-storage';

const APP_STATE_KEY = 'keyless_app_state_v1';

export type TrustedComputer = {
  computerName: string;
  computerDeviceId: string;
};

export type KeylessAppState = {
  setupComplete: boolean;
  trustedComputers: TrustedComputer[];
};

const DEFAULT_STATE: KeylessAppState = {
  setupComplete: false,
  trustedComputers: [],
};

export async function getAppState(): Promise<KeylessAppState> {
  try {
    const stored =
      await AsyncStorage.getItem(APP_STATE_KEY);

    if (!stored) {
      return DEFAULT_STATE;
    }

    const parsed =
      JSON.parse(stored) as KeylessAppState;

    return {
      setupComplete:
        parsed.setupComplete ?? false,

      trustedComputers:
        Array.isArray(parsed.trustedComputers)
          ? parsed.trustedComputers
          : [],
    };
  } catch (error) {
    console.error(
      'Could not load Keyless app state:',
      error
    );

    return DEFAULT_STATE;
  }
}

export async function saveAppState(
  state: KeylessAppState
): Promise<void> {
  await AsyncStorage.setItem(
    APP_STATE_KEY,
    JSON.stringify(state)
  );
}

export async function markSetupComplete(): Promise<void> {
  const current =
    await getAppState();

  await saveAppState({
    ...current,
    setupComplete: true,
  });
}

export async function addTrustedComputer(
  computer: TrustedComputer
): Promise<void> {
  const current =
    await getAppState();

  const withoutDuplicate =
    current.trustedComputers.filter(
      (existing) =>
        existing.computerDeviceId !==
        computer.computerDeviceId
    );

  await saveAppState({
    ...current,
    setupComplete: true,
    trustedComputers: [
      ...withoutDuplicate,
      computer,
    ],
  });
}

export async function clearAppState(): Promise<void> {
  await AsyncStorage.removeItem(
    APP_STATE_KEY
  );
}