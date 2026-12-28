<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { NButton, NForm, NFormItem, NInput, NSpace, useMessage } from 'naive-ui'
import { ShieldCheck, UserRound } from 'lucide-vue-next'

import { changeCredentials, getMe, linkIdentity, unlinkIdentity } from '@/features/auth/api/authApi'
import { useCurrentUser } from '@/features/auth/state/currentUser'
import { useI18n } from '@/shared/i18n'

const message = useMessage()
const { currentUser, setCurrentUser } = useCurrentUser()
const { errorText, t } = useI18n()
const isLoading = ref(false)
const isSaving = ref(false)
const isAdmin = ref(false)

const accountForm = reactive({
  username: '',
  password: '',
  current_password: '',
})
const roleText = computed(() => (isAdmin.value ? t('管理员', 'Admin') : t('普通账户', 'Standard account')))

async function refresh() {
  isLoading.value = true
  try {
    const user = await getMe()
    setCurrentUser(user)
    accountForm.username = user.username
    isAdmin.value = user.is_admin
  } catch (error) {
    message.error(errorText(error, '加载账户失败', 'Failed to load account'))
  } finally {
    isLoading.value = false
  }
}

async function saveAccount() {
  isSaving.value = true
  try {
    const user = await changeCredentials({
      password: accountForm.password,
      current_password: accountForm.current_password || undefined,
    })
    setCurrentUser(user)
    window.dispatchEvent(new CustomEvent('cpa:account-updated', { detail: user }))
    accountForm.username = user.username
    accountForm.password = ''
    accountForm.current_password = ''
    message.success(t('账户已更新', 'Account updated'))
  } catch (error) {
    message.error(errorText(error, '账户更新失败', 'Failed to update account'))
  } finally {
    isSaving.value = false
  }
}

async function toggleIdentity() {
  try {
    if (currentUser.value?.can_unlink) {
      await unlinkIdentity()
      await refresh()
    } else {
      window.location.assign((await linkIdentity()).url)
    }
  } catch (error) {
    message.error(errorText(error, '绑定更新失败', 'Failed to update SSO link'))
  }
}

onMounted(refresh)
</script>

<template>
  <section class="page">
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ t('账户设置', 'Account Settings') }}</h1>
        <p class="page-subtitle">{{ t('查看账号并更新当前登录密码', 'View your account and update the current sign-in password') }}</p>
      </div>
      <NSpace>
        <NButton secondary :loading="isLoading" @click="refresh">{{ t('刷新', 'Refresh') }}</NButton>
        <NButton v-if="currentUser?.can_change_password" type="primary" :loading="isSaving" @click="saveAccount">{{ t('保存账户', 'Save account') }}</NButton>
      </NSpace>
    </div>

    <div class="metric-grid account-settings-metrics">
      <div class="metric-card is-teal">
        <div class="metric-icon" aria-hidden="true">
          <UserRound :size="20" :stroke-width="2.2" />
        </div>
        <div class="metric-label">{{ t('当前账号', 'Current account') }}</div>
        <div class="metric-value">{{ accountForm.username || '-' }}</div>
        <div class="metric-footnote">{{ currentUser?.profile_name || t('登录身份', 'Sign-in identity') }}</div>
      </div>
      <div class="metric-card is-purple">
        <div class="metric-icon" aria-hidden="true">
          <ShieldCheck :size="20" :stroke-width="2.2" />
        </div>
        <div class="metric-label">{{ t('权限', 'Role') }}</div>
        <div class="metric-value">{{ roleText }}</div>
        <div class="metric-footnote">{{ t('当前会话', 'Current session') }}</div>
      </div>
    </div>

    <NSpace v-if="currentUser?.oidc_linked || currentUser?.can_link" align="center">
      <span v-if="currentUser.oidc_linked">{{ t('已绑定单点登录', 'SSO linked') }} · {{ currentUser.auth_method }}</span>
      <span v-if="currentUser.profile_email">{{ currentUser.profile_email }}</span>
      <NButton v-if="currentUser.can_link || currentUser.can_unlink" @click="toggleIdentity">
        {{ currentUser.can_unlink ? t('解除绑定', 'Unlink SSO') : t('绑定单点登录', 'Link SSO account') }}
      </NButton>
    </NSpace>
    <section v-if="currentUser?.can_change_password" class="panel">
      <div class="panel-inner">
        <h2 class="section-title">{{ t('账号与密码', 'Account and Password') }}</h2>
        <NForm :model="accountForm" label-placement="top">
          <div class="form-grid">
            <NFormItem :label="t('账号', 'Account')">
              <NInput v-model:value="accountForm.username" autocomplete="username" disabled />
            </NFormItem>
            <NFormItem :label="t('当前密码', 'Current password')">
              <NInput
                v-model:value="accountForm.current_password"
                type="password"
                show-password-on="mousedown"
                autocomplete="current-password"
              />
            </NFormItem>
            <NFormItem :label="t('新密码', 'New password')">
              <NInput
                v-model:value="accountForm.password"
                type="password"
                show-password-on="mousedown"
                autocomplete="new-password"
                @keyup.enter="saveAccount"
              />
            </NFormItem>
          </div>
        </NForm>
      </div>
    </section>
  </section>
</template>

<style scoped>
.account-settings-metrics {
  grid-template-columns: repeat(2, minmax(180px, 1fr));
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px 12px;
}

@media (max-width: 720px) {
  .account-settings-metrics {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 900px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
}
</style>
