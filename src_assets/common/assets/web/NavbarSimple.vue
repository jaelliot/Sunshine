<template>
  <nav class="navbar navbar-sunshine">
    <div class="container-fluid">
      <span class="navbar-brand d-inline-flex align-items-center gap-2">
        <img src="/images/logo-sunshine-45.png" width="36" height="36" alt="">
        <span>RenderSeat Host</span>
      </span>
      <ThemeToggle/>
    </div>
  </nav>
</template>

<script>
import ThemeToggle from './ThemeToggle.vue'

export default {
  components: {
    ThemeToggle,
  },
}
</script>
